// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU's VirtIO network card (run-qemu.py --net) as the wired interface en0. OASIS VirtIO 1.2 sections 4.2 (MMIO transport) and 5.1
// (network device).
//
// Received frames raise the transport's interrupt (a shared peripheral interrupt through ArmCpu); a thread call copies them into mbufs
// and hands them to the stack in batches. A sent frame is copied into the transmit queue by the sender itself; the queue asks for no
// interrupts and is reclaimed on the next send. The interface is made with the network KPIs, as UniXNU-sheng's WifiNet.cpp does; the
// registry entries at the end are what the system's network configuration looks for: an IONetworkStack to open, and an Ethernet
// controller with an interface below it, told by their class names.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/OSKextLib.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_ether.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
extern "C" {
#include <net/bpf.h>
}
#include <sys/kpi_mbuf.h>
#include <kern/thread.h>
#include <kern/thread_call.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
extern IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context, uint32_t *readback, uint64_t *router);
// (the header declares it without C linkage; the symbol is the C one)
int virtio_net_kev_post(struct kev_msg *) __asm__("_kev_post_msg");
void virtio_net_static_init(void) __asm__("__GLOBAL__sub_I_VirtioNet.cpp");
void native_virtio_net_probe(void);
// Stages: 1 device found, 2 queues running, 3 interface attached, 4 registry entries published. Error: the errno or IOReturn that stopped it.
volatile uint32_t native_virtio_net_stage, native_virtio_net_error, native_virtio_net_interrupts, native_virtio_net_rx_frames,
    native_virtio_net_rx_batches, native_virtio_net_rx_dropped, native_virtio_net_tx_frames, native_virtio_net_tx_dropped,
    native_virtio_net_stack_opens;
}

namespace {
constexpr unsigned kQueueSize = 256, kBufferBytes = 2048, kHeaderBytes = 12;   // virtio_net_hdr of version 1
constexpr uint32_t kDeviceNetwork = 1, kFeatureMac = 1u << 5;
constexpr uint64_t kTransportBase = 0x0a000000, kTransportStride = 0x200;      // QEMU virt's 32 transports ...
constexpr unsigned kTransportCount = 32, kFirstInterrupt = 48;                 // ... and their interrupts, SPI 16 to 47

struct Descriptor { uint64_t address; uint32_t length; uint16_t flags, next; };
struct Used { uint32_t id, length; };
inline void dmaBarrier() { __asm__ volatile("dmb osh" ::: "memory"); }

// Plain loads and stores only: under HVF, QEMU emulates a register access from the fault syndrome (see VirtioInput.cpp).
uintptr_t gRegisters;
uint32_t read32(unsigned at) { uint32_t v; __asm__ volatile("ldr %w0, [%1]" : "=r"(v) : "r"(gRegisters + at) : "memory"); return v; }
uint8_t read8(unsigned at) { uint32_t v; __asm__ volatile("ldrb %w0, [%1]" : "=r"(v) : "r"(gRegisters + at) : "memory"); return (uint8_t)v; }
void write32(unsigned at, uint32_t v) { __asm__ volatile("str %w0, [%1]\n\tdsb oshst" :: "r"(v), "r"(gRegisters + at) : "memory"); }
void write64(unsigned at, uint64_t v) { write32(at, (uint32_t)v); write32(at + 4, (uint32_t)(v >> 32)); }

struct Queue {
    IOBufferMemoryDescriptor *ring = nullptr, *data = nullptr;
    uint16_t available = 0, used = 0;
    unsigned char *memory() const { return static_cast<unsigned char *>(ring->getBytesNoCopy()); }
    unsigned char *buffer(unsigned i) const { return static_cast<unsigned char *>(data->getBytesNoCopy()) + i * kBufferBytes; }
    Descriptor *descriptors() const { return reinterpret_cast<Descriptor *>(memory()); }
    volatile uint16_t *availableRing() const { return reinterpret_cast<volatile uint16_t *>(memory() + 4096); }
    volatile uint16_t *usedHeader() const { return reinterpret_cast<volatile uint16_t *>(memory() + 8192); }
    volatile Used *usedRing() const { return reinterpret_cast<volatile Used *>(memory() + 8196); }

    IOReturn start(unsigned index, bool receive) {
        write32(0x30, index);
        if (read32(0x44) || read32(0x34) < kQueueSize) return kIOReturnUnsupported;
        const IOOptionBits direction = static_cast<IOOptionBits>(kIODirectionInOut);
        ring = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, direction | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous), 12288, 4096);
        data = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, direction, kQueueSize * kBufferBytes, 4096);
        if (!ring || !data) return kIOReturnNoMemory;
        IOByteCount length = 0;
        const uint64_t physical = ring->getPhysicalSegment(0, &length);
        if (!physical || length < 12288) return kIOReturnNoMemory;
        bzero(memory(), 12288);
        bzero(data->getBytesNoCopy(), kQueueSize * kBufferBytes);
        for (unsigned i = 0; i < kQueueSize; i++) {
            // Two buffers fill a page, so each is contiguous.
            const uint64_t address = data->getPhysicalSegment(i * kBufferBytes, &length);
            if (!address || length < kBufferBytes) return kIOReturnNoMemory;
            descriptors()[i] = {address, kBufferBytes, static_cast<uint16_t>(receive ? 2 : 0), 0};
            if (receive) availableRing()[2 + i] = (uint16_t)i;
        }
        availableRing()[0] = receive ? 0 : 1;   // VIRTQ_AVAIL_F_NO_INTERRUPT on the transmit queue
        available = receive ? kQueueSize : 0;
        dmaBarrier(); availableRing()[1] = available; dmaBarrier();
        write32(0x38, kQueueSize); write64(0x80, physical); write64(0x90, physical + 4096); write64(0xa0, physical + 8192);
        write32(0x44, 1);
        return kIOReturnSuccess;
    }
    void post(uint16_t index) { availableRing()[2 + available % kQueueSize] = index; ++available; }
    void publish(unsigned queue) {
        dmaBarrier(); availableRing()[1] = available; __asm__ volatile("dmb osh" ::: "memory");
        if (!(usedHeader()[0] & 1)) write32(0x50, queue);
    }
};

Queue gReceive, gTransmit;
IOLock *gTransmitLock;
uint16_t gFree[kQueueSize];
unsigned gFreeCount;
thread_call_t gReceiveCall;
ifnet_t gInterface;
uint8_t gMac[6];

void interrupt(void *) {
    const uint32_t pending = read32(0x60) & 3;
    if (!pending) return;
    write32(0x64, pending);
    native_virtio_net_interrupts = native_virtio_net_interrupts + 1;
    thread_call_enter(gReceiveCall);
}

// One frame as an mbuf: two bytes ahead of the Ethernet header put the IP header on a 4-byte boundary.
mbuf_t copyFrame(const unsigned char *frame, size_t length) {
    mbuf_t m = nullptr;
    if (mbuf_allocpacket(MBUF_DONTWAIT, length + 2, nullptr, &m)) return nullptr;
    size_t done = 0;
    bool first = true;
    for (mbuf_t n = m; n && done < length; n = mbuf_next(n), first = false) {
        size_t room = mbuf_maxlen(n) - mbuf_leadingspace(n);
        if (first) {
            if (room < 2 + ETHER_HDR_LEN) break;
            mbuf_setdata(n, static_cast<uint8_t *>(mbuf_datastart(n)) + mbuf_leadingspace(n) + 2, 0);
            room -= 2;
        }
        const size_t take = length - done < room ? length - done : room;
        memcpy(mbuf_data(n), frame + done, take);
        mbuf_setlen(n, take);
        done += take;
    }
    if (done != length) { mbuf_freem(m); return nullptr; }
    mbuf_pkthdr_setlen(m, length);
    mbuf_pkthdr_setrcvif(m, gInterface);
    bpf_tap_in(gInterface, DLT_EN10MB, m, nullptr, 0);
    mbuf_pkthdr_setheader(m, mbuf_data(m));
    mbuf_adj(m, ETHER_HDR_LEN);
    mbuf_setnextpkt(m, nullptr);
    return m;
}

void receive(thread_call_param_t, thread_call_param_t) {
    while (gReceive.usedHeader()[1] != gReceive.used) {
        mbuf_t head = nullptr, tail = nullptr;
        struct ifnet_stat_increment_param statistics = {};
        for (unsigned n = 0; n < 64 && gReceive.usedHeader()[1] != gReceive.used; n++) {
            dmaBarrier();
            const uint32_t index = gReceive.usedRing()[gReceive.used % kQueueSize].id, bytes = gReceive.usedRing()[gReceive.used % kQueueSize].length;
            ++gReceive.used;
            if (index >= kQueueSize) { native_virtio_net_rx_dropped = native_virtio_net_rx_dropped + 1; continue; }
            mbuf_t m = nullptr;
            if (gInterface && bytes >= kHeaderBytes + ETHER_HDR_LEN && bytes <= kBufferBytes)
                m = copyFrame(gReceive.buffer(index) + kHeaderBytes, bytes - kHeaderBytes);
            gReceive.post((uint16_t)index);
            if (!m) { native_virtio_net_rx_dropped = native_virtio_net_rx_dropped + 1; continue; }
            if (tail) mbuf_setnextpkt(tail, m); else head = m;
            tail = m;
            statistics.packets_in++;
            statistics.bytes_in += bytes - kHeaderBytes;
        }
        gReceive.publish(0);
        if (!head) continue;
        native_virtio_net_rx_frames = native_virtio_net_rx_frames + statistics.packets_in;
        native_virtio_net_rx_batches = native_virtio_net_rx_batches + 1;
        ifnet_input(gInterface, head, &statistics);
    }
}

errno_t output(ifnet_t ifp, mbuf_t m) {
    const size_t length = mbuf_pkthdr_len(m);
    errno_t error = EINVAL;
    if (length >= ETHER_HDR_LEN && length <= kBufferBytes - kHeaderBytes) {
        bpf_tap_out(ifp, DLT_EN10MB, m, nullptr, 0);
        IOLockLock(gTransmitLock);
        while (gTransmit.usedHeader()[1] != gTransmit.used) {
            dmaBarrier();
            const uint32_t index = gTransmit.usedRing()[gTransmit.used % kQueueSize].id;
            ++gTransmit.used;
            if (index < kQueueSize && gFreeCount < kQueueSize) gFree[gFreeCount++] = (uint16_t)index;
        }
        error = ENOBUFS;
        if (gFreeCount) {
            const uint16_t index = gFree[--gFreeCount];
            unsigned char *buffer = gTransmit.buffer(index);
            bzero(buffer, kHeaderBytes);
            if (!(error = mbuf_copydata(m, 0, length, buffer + kHeaderBytes))) {
                gTransmit.descriptors()[index].length = (uint32_t)(length + kHeaderBytes);
                gTransmit.post(index);
                gTransmit.publish(1);
            } else gFree[gFreeCount++] = index;
        }
        IOLockUnlock(gTransmitLock);
    }
    mbuf_freem(m);
    if (error) native_virtio_net_tx_dropped = native_virtio_net_tx_dropped + 1;
    else native_virtio_net_tx_frames = native_virtio_net_tx_frames + 1;
    ifnet_stat_increment_out(ifp, error ? 0 : 1, error ? 0 : (uint32_t)length, error ? 1 : 0);
    return error;
}

errno_t control(ifnet_t, unsigned long command, void *data) {
    switch (command) {
    case SIOCGIFMEDIA: {
        struct ifmediareq *media = static_cast<struct ifmediareq *>(data);
        media->ifm_current = media->ifm_active = IFM_ETHER | IFM_1000_T | IFM_FDX;
        media->ifm_mask = 0;
        media->ifm_status = IFM_AVALID | IFM_ACTIVE;
        media->ifm_count = 0;
        return 0;
    }
    case SIOCSIFFLAGS: case SIOCSIFMTU: case SIOCADDMULTI: case SIOCDELMULTI: case SIOCSIFADDR: case SIOCSIFMEDIA: return 0;
    default: return EOPNOTSUPP;
    }
}
void event(ifnet_t, const struct kev_msg *) {}

IOReturn startDevice(uint64_t physical) {
    write32(0x70, 0);
    for (unsigned i = 0; read32(0x70) && i < 1000; i++) IODelay(10);
    write32(0x70, 1); write32(0x70, 3);
    write32(0x14, 1); if (!(read32(0x10) & 1)) return kIOReturnUnsupported;   // VIRTIO_F_VERSION_1
    write32(0x14, 0); if (!(read32(0x10) & kFeatureMac)) return kIOReturnUnsupported;
    write32(0x24, 0); write32(0x20, kFeatureMac); write32(0x24, 1); write32(0x20, 1);
    write32(0x70, 11); if ((read32(0x70) & (8 | 64 | 128)) != 8) return kIOReturnUnsupported;
    for (unsigned i = 0; i < sizeof gMac; i++) gMac[i] = read8(0x100 + i);
    IOReturn result = gReceive.start(0, true);
    if (!result) result = gTransmit.start(1, false);
    if (result) return result;
    for (unsigned i = 0; i < kQueueSize; i++) gFree[gFreeCount++] = (uint16_t)i;
    gTransmitLock = IOLockAlloc();
    gReceiveCall = thread_call_allocate_with_options(receive, nullptr, THREAD_CALL_PRIORITY_KERNEL_HIGH, THREAD_CALL_OPTIONS_ONCE);
    if (!gTransmitLock || !gReceiveCall) return kIOReturnNoMemory;
    result = armcpu_spi_attach(kFirstInterrupt + (uint32_t)((physical - kTransportBase) / kTransportStride), false, interrupt, nullptr, nullptr, nullptr);
    if (result) return result;
    write32(0x70, 15);
    return (read32(0x70) & (15 | 64 | 128)) == 15 ? kIOReturnSuccess : kIOReturnDeviceError;
}

errno_t attachInterface() {
    static const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    struct ifnet_init_eparams p = {};
    p.ver = IFNET_INIT_CURRENT_VERSION; p.len = sizeof p; p.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO;
    p.name = "en"; p.unit = 0; p.family = IFNET_FAMILY_ETHERNET; p.type = IFT_ETHER;
    p.output = output; p.demux = ether_demux; p.add_proto = ether_add_proto; p.del_proto = ether_del_proto;
    p.check_multi = ether_check_multi; p.framer = ether_frameout; p.ioctl = control; p.event = event;
    p.broadcast_addr = broadcast; p.broadcast_len = sizeof broadcast;
    ifnet_t made = nullptr;
    errno_t error = ifnet_allocate_extended(&p, &made);
    if (error) return error;
    ifnet_set_mtu(made, ETHERMTU);
    ifnet_set_flags(made, IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST, 0xffff);
    ifnet_set_baudrate(made, 1000000000ULL);
    ifnet_set_hdrlen(made, ETHER_HDR_LEN);
    ifnet_set_addrlen(made, ETHER_ADDR_LEN);
    ifnet_set_eflags(made, IFEF_ENQUEUE_MULTI, IFEF_ENQUEUE_MULTI);
    if ((error = ifnet_attach(made, nullptr))) { ifnet_release(made); return error; }
    ifnet_set_lladdr(made, gMac, sizeof gMac);
    // The DHCP client sends through the packet filter while the interface has no address; its driver attaches it.
    error = bpf_attach(made, DLT_EN10MB, ETHER_HDR_LEN, nullptr, nullptr);
    gInterface = made;
    ifnet_set_flags(made, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
    struct net_event_data link = {};
    link.if_family = IFNET_FAMILY_ETHERNET;
    strlcpy(link.if_name, "en", sizeof link.if_name);
    struct kev_msg message = {};
    message.vendor_code = KEV_VENDOR_APPLE; message.kev_class = KEV_NETWORK_CLASS; message.kev_subclass = KEV_DL_SUBCLASS;
    message.event_code = KEV_DL_LINK_ON;
    message.dv[0].data_length = sizeof link; message.dv[0].data_ptr = &link;
    virtio_net_kev_post(&message);
    return error;
}
}

// ---- registry entries ----
// The names are the original networking family's: the network configuration tells an interface by them. That family drives nothing here.
class IONetworkController : public IOService { OSDeclareDefaultStructors(IONetworkController); };
OSDefineMetaClassAndStructors(IONetworkController, IOService)
class IOEthernetController : public IONetworkController { OSDeclareDefaultStructors(IOEthernetController); };
OSDefineMetaClassAndStructors(IOEthernetController, IONetworkController)
class IONetworkInterface : public IOService { OSDeclareDefaultStructors(IONetworkInterface); };
OSDefineMetaClassAndStructors(IONetworkInterface, IOService)
class IOEthernetInterface : public IONetworkInterface { OSDeclareDefaultStructors(IOEthernetInterface); };
OSDefineMetaClassAndStructors(IOEthernetInterface, IONetworkInterface)
// The interface namer opens this service before it reports that IOKit is quiet; the interface here has its name already, so its commands
// need no work.
class IONetworkStackUserClient : public IOUserClient {
    OSDeclareDefaultStructors(IONetworkStackUserClient);
public:
    IOReturn setProperties(OSObject *) APPLE_KEXT_OVERRIDE { return kIOReturnSuccess; }
    IOReturn clientClose() APPLE_KEXT_OVERRIDE { terminate(); return kIOReturnSuccess; }
};
OSDefineMetaClassAndStructors(IONetworkStackUserClient, IOUserClient)
class IONetworkStack : public IOService {
    OSDeclareDefaultStructors(IONetworkStack);
public:
    IOReturn newUserClient(task_t task, void *security, UInt32 type, OSDictionary *, IOUserClient **handler) APPLE_KEXT_OVERRIDE {
        IONetworkStackUserClient *client = OSTypeAlloc(IONetworkStackUserClient);
        if (!client || !client->initWithTask(task, security, type)) { OSSafeReleaseNULL(client); return kIOReturnNoMemory; }
        if (!client->attach(this)) { client->release(); return kIOReturnError; }
        if (!client->start(this)) { client->detach(this); client->release(); return kIOReturnError; }
        native_virtio_net_stack_opens = native_virtio_net_stack_opens + 1;
        *handler = client;
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(IONetworkStack, IOService)

namespace {
// Consumes the caller's reference; the registry keeps the service.
bool publish(IOService *service, IOService *provider, const char *name) {
    if (!service || !provider || !service->attach(provider)) { OSSafeReleaseNULL(service); return false; }
    service->setName(name);
    const bool started = service->start(provider);
    if (started) service->registerService(); else service->detach(provider);
    service->release();
    return started;
}
void number(IOService *service, const char *key, uint32_t value) {
    if (OSNumber *n = OSNumber::withNumber(value, 32)) { service->setProperty(key, n); n->release(); }
}
IOReturn publishRegistry() {
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return kIOReturnNoResources;
    virtio_net_static_init();
    IOReturn result = OSMetaClass::postModLoad(handle);
    if (result) return result;
    IOService *platform = IOService::getPlatform();
    IONetworkStack *stack = OSTypeAlloc(IONetworkStack);
    IOEthernetController *controller = OSTypeAlloc(IOEthernetController);
    IOEthernetInterface *interface = OSTypeAlloc(IOEthernetInterface);
    if (!stack || !controller || !interface || !stack->init() || !controller->init() || !interface->init()) {
        OSSafeReleaseNULL(stack); OSSafeReleaseNULL(controller); OSSafeReleaseNULL(interface);
        return kIOReturnNoMemory;
    }
    if (OSData *mac = OSData::withBytes(gMac, sizeof gMac)) { controller->setProperty("IOMACAddress", mac); mac->release(); }
    controller->setProperty("IOBuiltin", true);
    interface->setProperty("IOInterfaceName", "en0"); interface->setProperty("BSD Name", "en0");
    interface->setProperty("IOInterfaceNamePrefix", "en");
    interface->setProperty("IOBuiltin", true); interface->setProperty("IOPrimaryInterface", true);
    number(interface, "IOInterfaceType", IFT_ETHER); number(interface, "IOInterfaceUnit", 0);
    const bool published = publish(stack, platform, "IONetworkStack") && publish(controller, platform, "VirtioNetController");
    if (!published) { interface->release(); return kIOReturnNotAttached; }
    return publish(interface, controller, "VirtioNetInterface") ? kIOReturnSuccess : kIOReturnNotAttached;
}

void bringUp(void *, wait_result_t) {
    // The packet filter and the protocol families are ready once BSD has configured itself.
    OSDictionary *matching = IOService::resourceMatching("IOBSD");
    IOService *bsd = matching ? IOService::waitForMatchingService(matching, 60000000000ULL) : nullptr;
    OSSafeReleaseNULL(bsd); OSSafeReleaseNULL(matching);
    IOSleep(500);
    const errno_t error = attachInterface();
    if (error) native_virtio_net_error = (uint32_t)error;
    if (!gInterface) return;
    native_virtio_net_stage = 3;
    if (const IOReturn result = publishRegistry()) { native_virtio_net_error = (uint32_t)result; return; }
    native_virtio_net_stage = 4;
}
}

void native_virtio_net_probe(void) {
    if (gRegisters) return;
    OSDictionary *matching = IOService::nameMatching("virtio,mmio");
    OSIterator *services = matching ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!services) return;
    while (IOService *provider = OSDynamicCast(IOService, services->getNextObject())) {
        IOMemoryMap *mapping = provider->mapDeviceMemoryWithIndex(0);
        if (!mapping) continue;
        const uint64_t physical = mapping->getPhysicalAddress();
        gRegisters = mapping->getVirtualAddress();
        if (mapping->getLength() < kTransportStride || physical < kTransportBase || physical >= kTransportBase + kTransportCount * kTransportStride ||
            read32(0) != 0x74726976 || read32(4) != 2 || read32(8) != kDeviceNetwork) {
            gRegisters = 0;
            mapping->release();
            continue;
        }
        native_virtio_net_stage = 1;
        if (const IOReturn result = startDevice(physical)) {
            native_virtio_net_error = (uint32_t)result;
            write32(0x70, 0);   // reset: a device that got its queues may still write into them
            break;
        }
        native_virtio_net_stage = 2;
        thread_t thread = THREAD_NULL;
        if (kernel_thread_start(bringUp, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
        else native_virtio_net_error = (uint32_t)kIOReturnNoResources;
        break;
    }
    services->release();
}
