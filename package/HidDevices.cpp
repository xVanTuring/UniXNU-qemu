// SPDX-License-Identifier: BSD-2-Clause-Patent
// The Apple Pencil and the hardware keyboard of the QEMU board: two HID devices beside NativeHidInput's touch screen, subclasses of the
// original IOHIDDevice under the original IOHIDEventDriver (the ABI header and the bindings of build-sheng-hid-input.py).
//
// The pencil. backboardd files a digitizer by its service's primary usage pair: 0x0D/0x20 is the main display's pencil digitizer, and what
// comes from it is a UITouchTypePencil. The report carries tip, barrel, range, position and pressure. The event driver leaves two things
// undone, so its dispatchEvent is wrapped, as on gts7xlwifi (S Pen) and UniXNU_elden: pressure arrives as 0..1 where UIKit takes 0..1000
// (AccurateMaxDigitizerPressureValue), and tilt is dropped, so the altitude and the azimuth go into the event here.
//
// Samples come from two places: VirtioInput.cpp (the pointer of QEMU's window while Option is held) and a ring in the shared window that
// scripts/qemu-pencil.py fills on the Mac. Each sample of the ring says how long after the one before it is due, and a timer plays them at
// that pace: a stroke has the same speed each time, whatever the Mac is doing.
//
// The keyboard: QEMU's key events as the usages of a boot keyboard. Without it (run-qemu.py --no-keyboard) iPadOS shows its own on screen.
#include "OriginalHidDeviceABI.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSString.h>
#include <mach/kmod.h>
#include <mach/mach_time.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
void qemu_hid_static_init(void) __asm__("__GLOBAL__sub_I_HidDevices.cpp");
extern volatile uint32_t native_hid_stage;
extern volatile int native_hid_input_meta_status;
bool native_fw_cfg_read(const char *name, char *text, size_t capacity);
void *native_shared_window_page(uint64_t offset, uint64_t bytes);
// Stage: 1 classes registered, 2 started, 3 event driver found, stamped and wrapped.
volatile uint32_t native_pencil_stage, native_pencil_reports, native_pencil_refused, native_pencil_events, native_pencil_untilted;
volatile uint32_t native_keyboard_stage, native_keyboard_reports;
volatile int native_qemu_hid_status = -1;
void native_qemu_hid_probe(void);
void native_pencil_sample(uint32_t x, uint32_t y, uint32_t pressure, uint32_t altitude, uint32_t azimuth, uint32_t flags);
bool native_keyboard_key(uint16_t code, bool down);
}

namespace {
constexpr uint64_t kMailbox = 0x1000, kMagic = 0x314c49434e455051;      // "QPENCIL1", in the kernel's 64 KiB of the shared window
constexpr uint32_t kSamples = 1024;
enum : uint16_t {kTip = 1, kBarrel = 2, kRange = 4};
struct Sample {                   // scripts/qemu-pencil.py writes the same 16 bytes
    uint32_t afterUs;             // since the sample before it
    uint16_t x, y;                // 0..32767 across the screen
    uint16_t pressure;            // 0..4095
    uint16_t flags;
    uint16_t altitude, azimuth;   // hundredths of a degree: 9000 upright; 0 points along x, clockwise
};
struct Mailbox {
    uint64_t magic;               // guest, once the pencil takes samples
    uint64_t written;             // host: samples put into the ring
    uint64_t read;                // guest: samples played
    uint64_t stage, reports, refused, events, untilted;   // guest: the counters above
    uint64_t reserved[24];
    Sample ring[kSamples];
};
static_assert(sizeof(Sample) == 16 && sizeof(Mailbox) == 256 + 16 * kSamples && kMailbox + sizeof(Mailbox) <= 0x10000, "the mailbox's layout");

// The keyboard's application collection, report 1: a boot keyboard. The pencil has it too, never sent: the event system opens a separate
// device's service only when the generic keyboard personality can match it (gts7xlwifi, combo26).
const unsigned char kKeyboard[] = {
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x03,
    0x19, 0x00, 0x29, 0x65, 0x15, 0x00, 0x25, 0x65, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xc0,
};
// Report 7: Stylus; tip, barrel, range, x, y, pressure. The event driver never calibrates pressure and maps an uncalibrated element's
// logical range onto -1..1, so -4095..4095 is declared and 0..4095 sent.
const unsigned char kStylus[] = {
    0x05, 0x0d, 0x09, 0x20, 0xa1, 0x01, 0x85, 0x07, 0x09, 0x20, 0xa1, 0x00,
    0x09, 0x42, 0x09, 0x44, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02, 0x95, 0x05, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x05, 0x0d, 0x09, 0x30, 0x16, 0x01, 0xf0, 0x26, 0xff, 0x0f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02, 0xc0, 0xc0,
};

// The original IOHIDEvent of IOHIDFamily-2031 (vtable slots, fields and the event's data as UniXNU_elden audited them against this kernel).
namespace event {
enum {kDriverSlots = 220, kDispatch = 198, kGetType = 18, kGetInteger = 23, kGetFixed = 25, kSetFixed = 26};
enum : uint32_t {kDigitizer = 11, kType = 0xb0004, kStylusType = 0, kPressure = 0xb000a, kAltitude = 0xb000f, kAzimuth = 0xb0010};
constexpr int32_t kMaximumForce = 1000;
constexpr unsigned kData = 16, kChildren = 24, kOrientation = 64, kPolarBytes = 76;
constexpr uint32_t kPolar = 1;
uintptr_t originalDispatch;
// The angles of the report being handled (the driver dispatches inside handleReport), as UIKit reads them: IOFixed radians, the altitude's from
// upright (altitudeAngle is pi/2 less it) and the azimuth's counterclockwise. PencilTest showed both.
int32_t altitude, azimuth;
int32_t radians(int32_t hundredths) {return (int32_t)((int64_t)hundredths * 65536 * 314159265 / (18000LL * 100000000));}

template <typename R, typename... A> R call(void *object, unsigned slot, A... args) {
    return reinterpret_cast<R (*)(void *, A...)>((*reinterpret_cast<uintptr_t **>(object))[slot])(object, args...);
}
void complete(OSObject *object) {
    if (!object || !object->metaCast("IOHIDEvent") || call<uint32_t, IOOptionBits>(object, kGetType, 0) != kDigitizer) return;
    if ((uint32_t)call<int32_t, uint32_t, IOOptionBits>(object, kGetInteger, kType, 0) != kStylusType) return;
    const int32_t pressure = call<int32_t, uint32_t, IOOptionBits>(object, kGetFixed, kPressure, 0);
    if (pressure > 0) call<void, uint32_t, int32_t, IOOptionBits>(object, kSetFixed, kPressure, pressure * kMaximumForce, 0);
    native_pencil_events = native_pencil_events + 1;
    // The event's data: its size and type, then the digitizer's fields; the setters take the polar fields only of a polar event.
    uint8_t *data = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(object) + kData);
    if (!data || *reinterpret_cast<uint32_t *>(data) < kPolarBytes || *reinterpret_cast<uint32_t *>(data + 4) != kDigitizer ||
        *reinterpret_cast<uint32_t *>(data + kOrientation) > kPolar) {
        native_pencil_untilted = native_pencil_untilted + 1;
        return;
    }
    *reinterpret_cast<uint32_t *>(data + kOrientation) = kPolar;
    call<void, uint32_t, int32_t, IOOptionBits>(object, kSetFixed, kAltitude, altitude, 0);
    call<void, uint32_t, int32_t, IOOptionBits>(object, kSetFixed, kAzimuth, azimuth, 0);
}
void dispatch(IOService *self, OSObject *object, IOOptionBits options) {
    if (object && call<uint32_t, IOOptionBits>(object, kGetType, 0) == kDigitizer) {
        OSArray *children = *reinterpret_cast<OSArray **>(reinterpret_cast<uint8_t *>(object) + kChildren);
        if (!children) complete(object);
        else if (OSDynamicCast(OSArray, children))
            for (unsigned i = 0; i < children->getCount(); i++) complete(children->getObject(i));
    }
    reinterpret_cast<void (*)(IOService *, OSObject *, IOOptionBits)>(originalDispatch)(self, object, options);
}
// This one driver gets a copy of its class's table with the wrapped entry; it lives until the reset.
bool wrap(IORegistryEntry *driver) {
    if (originalDispatch) return true;
    const OSMetaClass *meta = driver->getMetaClass();
    if (!meta || strcmp(meta->getClassName(), "IOHIDEventDriver")) return false;
    const uintptr_t *table = *reinterpret_cast<uintptr_t **>(driver);
    uintptr_t *copy = static_cast<uintptr_t *>(IOMalloc(kDriverSlots * sizeof(uintptr_t)));
    if (!copy) return false;
    memcpy(copy, table, kDriverSlots * sizeof(uintptr_t));
    originalDispatch = copy[kDispatch];
    copy[kDispatch] = (uintptr_t)&dispatch;
    __asm__ volatile("dmb ish" ::: "memory");
    *reinterpret_cast<uintptr_t **>(driver) = copy;
    return true;
}
}

IORegistryEntry *eventDriver(IORegistryEntry *parent, unsigned depth) {
    OSIterator *children = depth ? parent->getChildIterator(gIOServicePlane) : nullptr;
    if (!children) return nullptr;
    IORegistryEntry *found = nullptr;
    while (OSObject *child = children->getNextObject()) {
        IORegistryEntry *entry = OSDynamicCast(IORegistryEntry, child);
        if (!entry) continue;
        if ((found = entry->metaCast("IOHIDEventDriver") ? entry : eventDriver(entry, depth - 1))) break;
    }
    children->release();
    return found;
}
uint64_t microseconds(uint64_t ticks) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(ticks, &ns);
    return ns / 1000;
}
}

class QemuHid : public IOHIDDevice {
    OSDeclareDefaultStructors(QemuHid)
public:
    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *timer = nullptr;
    volatile Mailbox *mailbox = nullptr;
    uint64_t due = 0;             // when the next sample of the ring is, in microseconds since boot; 0: with the first one to come
    bool pencil = false, driverReady = false, down = false;
    uint8_t keys[8] = {1};        // report 1: identifier, modifiers, then six usages (the reserved byte is put in as it is sent)

    IOWorkLoop *getWorkLoop() const override {return loop;}
    OSString *newTransportString() const override {return OSString::withCString(pencil ? "Virtual" : "USB");}
    OSString *newProductString() const override {return OSString::withCString(pencil ? "Apple Pencil (QEMU)" : "Keyboard (QEMU)");}
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        if (!out) return kIOReturnBadArgument;
        unsigned char both[sizeof kKeyboard + sizeof kStylus];
        memcpy(both, kKeyboard, sizeof kKeyboard);
        memcpy(both + sizeof kKeyboard, kStylus, sizeof kStylus);
        *out = IOBufferMemoryDescriptor::withBytes(both, pencil ? sizeof both : sizeof kKeyboard, kIODirectionNone);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }
    bool start(IOService *provider) override {
        loop = IOWorkLoop::workLoop();
        if (!loop || !setProperty("HIDDefaultBehavior", true)) return false;
        if (pencil && !(setProperty("Built-In", true) && setProperty("DisplayIntegrated", true) && setProperty("DigitizerCollectionDispatch", true)))
            return false;
        if (!IOHIDDevice::start(provider)) return false;
        if (pencil) {
            timer = IOTimerEventSource::timerEventSource(this, [](OSObject *owner, IOTimerEventSource *) {static_cast<QemuHid *>(owner)->play();});
            if (!timer || loop->addEventSource(timer) != kIOReturnSuccess) {IOHIDDevice::stop(provider); return false;}
        }
        thread_t waiter = nullptr;
        if (kernel_thread_start([](void *context, wait_result_t) {static_cast<QemuHid *>(context)->awaitDriver();}, this, &waiter) == KERN_SUCCESS)
            thread_deallocate(waiter);
        return true;
    }
    void stop(IOService *provider) override {
        if (timer) {timer->cancelTimeout(); loop->removeEventSource(timer);}
        IOHIDDevice::stop(provider);
    }
    void free() override {
        OSSafeReleaseNULL(timer);
        OSSafeReleaseNULL(loop);
        IOHIDDevice::free();
    }
    // The first collection makes the pencil's services keyboards (1/6); backboardd reads the pair when it first sees them, so they become
    // the pencil's as soon as the event driver is there.
    void awaitDriver() {
        for (unsigned ms = 0; ms < 180000; ms += 2, IOSleep(2)) {
            IORegistryEntry *driver = eventDriver(this, 4);
            if (!driver) continue;
            if (!pencil) {driverReady = true; native_keyboard_stage = 3; return;}
            IORegistryEntry *const services[] = {driver, driver->getParentEntry(gIOServicePlane)};
            for (IORegistryEntry *entry : services) {
                if (!entry) continue;
                entry->setProperty("Built-In", kOSBooleanTrue);
                entry->setProperty("DisplayIntegrated", kOSBooleanTrue);
                entry->setProperty("PrimaryUsagePage", 0x0dULL, 32);
                entry->setProperty("PrimaryUsage", 0x20ULL, 32);
                entry->setProperty("AccurateMaxDigitizerPressureValue", (unsigned long long)event::kMaximumForce, 32);
            }
            if (!event::wrap(driver)) return;
            driverReady = true;
            native_pencil_stage = 3;
            mailbox = static_cast<volatile Mailbox *>(native_shared_window_page(kMailbox, sizeof(Mailbox)));
            if (mailbox) {
                mailbox->read = mailbox->written;
                __asm__ volatile("dmb ish" ::: "memory");
                mailbox->magic = kMagic;
                timer->setTimeoutMS(8);
            }
            return;
        }
    }
    IOReturn report(const void *bytes, size_t length) {
        IOBufferMemoryDescriptor *memory = IOBufferMemoryDescriptor::withBytes(bytes, length, kIODirectionNone);
        const IOReturn result = memory ? handleReport(memory, 0, 0) : kIOReturnNoMemory;
        OSSafeReleaseNULL(memory);
        return result;
    }
    // On the work loop. The pencil of this iPad has no hover: out of range as soon as the tip is up.
    void send(const Sample &s) {
        if (!driverReady) return;
        const bool tip = (s.flags & kTip) && s.pressure;
        if (!tip && !down) return;
        down = tip;
        const uint16_t x = min(s.x, (uint16_t)0x7fff), y = min(s.y, (uint16_t)0x7fff), p = tip ? min(s.pressure, (uint16_t)4095) : 0;
        const uint8_t bytes[8] = {7, (uint8_t)(tip ? 1 | ((s.flags & kBarrel) ? 2 : 0) | 4 : 0), (uint8_t)x, (uint8_t)(x >> 8),
                                  (uint8_t)y, (uint8_t)(y >> 8), (uint8_t)p, (uint8_t)(p >> 8)};
        event::altitude = event::radians(9000 - min(s.altitude, (uint16_t)9000));
        event::azimuth = event::radians((36000 - s.azimuth % 36000) % 36000);
        if (report(bytes, sizeof bytes) == kIOReturnSuccess) native_pencil_reports = native_pencil_reports + 1;
        else native_pencil_refused = native_pencil_refused + 1;
    }
    void play() {
        const uint64_t now = microseconds(mach_absolute_time());
        uint32_t wait = 8000;
        while (mailbox->read != mailbox->written) {
            __asm__ volatile("dmb ish" ::: "memory");
            Sample s;
            memcpy(&s, const_cast<const Sample *>(&mailbox->ring[mailbox->read % kSamples]), sizeof s);
            // A stroke starts now; one that fell behind (the guest was stopped) goes on from now, not in a burst.
            const uint64_t at = due ? due + min(s.afterUs, 10000000u) : now;
            if (at > now) {wait = (uint32_t)min(at - now, (uint64_t)1000000); break;}
            due = now - at > 50000 ? now : at;
            send(s);
            mailbox->read = mailbox->read + 1;
        }
        if (mailbox->read == mailbox->written) due = 0;
        mailbox->stage = native_pencil_stage; mailbox->reports = native_pencil_reports; mailbox->refused = native_pencil_refused;
        mailbox->events = native_pencil_events; mailbox->untilted = native_pencil_untilted;
        timer->setTimeoutUS(max(wait, 100u));
    }
    void key(uint8_t usage, bool pressed) {
        if (usage >= 0xe0) keys[1] = pressed ? keys[1] | 1 << (usage - 0xe0) : keys[1] & ~(1 << (usage - 0xe0));
        else {
            uint8_t *free = nullptr, *held = nullptr;
            for (unsigned i = 2; i < 8; i++) {
                if (keys[i] == usage) held = &keys[i];
                else if (!keys[i] && !free) free = &keys[i];
            }
            if (pressed && !held && free) *free = usage;
            if (!pressed && held) *held = 0;
        }
        const uint8_t bytes[9] = {1, keys[1], 0, keys[2], keys[3], keys[4], keys[5], keys[6], keys[7]};
        if (driverReady && report(bytes, sizeof bytes) == kIOReturnSuccess) native_keyboard_reports = native_keyboard_reports + 1;
    }
};
OSDefineMetaClassAndStructors(QemuHid, IOHIDDevice)

namespace {
QemuHid *thePencil, *theKeyboard;
// Linux's key codes (the VirtIO keyboard's) as usages of HID's keyboard page.
const uint8_t kUsages[128] = {
    [1] = 0x29, [2] = 0x1e, [3] = 0x1f, [4] = 0x20, [5] = 0x21, [6] = 0x22, [7] = 0x23, [8] = 0x24, [9] = 0x25, [10] = 0x26, [11] = 0x27,
    [12] = 0x2d, [13] = 0x2e, [14] = 0x2a, [15] = 0x2b, [16] = 0x14, [17] = 0x1a, [18] = 0x08, [19] = 0x15, [20] = 0x17, [21] = 0x1c,
    [22] = 0x18, [23] = 0x0c, [24] = 0x12, [25] = 0x13, [26] = 0x2f, [27] = 0x30, [28] = 0x28, [29] = 0xe0, [30] = 0x04, [31] = 0x16,
    [32] = 0x07, [33] = 0x09, [34] = 0x0a, [35] = 0x0b, [36] = 0x0d, [37] = 0x0e, [38] = 0x0f, [39] = 0x33, [40] = 0x34, [41] = 0x35,
    [42] = 0xe1, [43] = 0x31, [44] = 0x1d, [45] = 0x1b, [46] = 0x06, [47] = 0x19, [48] = 0x05, [49] = 0x11, [50] = 0x10, [51] = 0x36,
    [52] = 0x37, [53] = 0x38, [54] = 0xe5, [55] = 0x55, [56] = 0xe2, [57] = 0x2c, [58] = 0x39, [96] = 0x58, [97] = 0xe4, [100] = 0xe6,
    [103] = 0x52, [104] = 0x4b, [105] = 0x50, [106] = 0x4f, [107] = 0x4d, [108] = 0x51, [109] = 0x4e, [111] = 0x4c, [125] = 0xe3, [126] = 0xe7,
};
QemuHid *publish(IOService *resource, bool pencil) {
    QemuHid *device = new QemuHid;
    if (!device || !device->init()) {OSSafeReleaseNULL(device); return nullptr;}
    device->pencil = pencil;
    if (!device->attach(resource)) {device->release(); return nullptr;}
    if (!device->start(resource)) {device->detach(resource); device->release(); return nullptr;}
    return device;
}
}

void native_pencil_sample(uint32_t x, uint32_t y, uint32_t pressure, uint32_t altitude, uint32_t azimuth, uint32_t flags) {
    if (!thePencil) return;
    Sample sample = {0, (uint16_t)x, (uint16_t)y, (uint16_t)pressure, (uint16_t)flags, (uint16_t)altitude, (uint16_t)azimuth};
    thePencil->loop->runAction([](OSObject *owner, void *s, void *, void *, void *) -> IOReturn {
        static_cast<QemuHid *>(owner)->send(*static_cast<const Sample *>(s));
        return kIOReturnSuccess;
    }, thePencil, &sample);
}
bool native_keyboard_key(uint16_t code, bool down) {
    if (!theKeyboard || code >= sizeof kUsages || !kUsages[code]) return false;
    theKeyboard->loop->runAction([](OSObject *owner, void *usage, void *pressed, void *, void *) -> IOReturn {
        static_cast<QemuHid *>(owner)->key((uint8_t)(uintptr_t)usage, pressed != nullptr);
        return kIOReturnSuccess;
    }, theKeyboard, (void *)(uintptr_t)kUsages[code], (void *)(uintptr_t)down);
    return true;
}
// After NativeHidInput's devices: IOHIDFamily and its event driver are loaded then.
void native_qemu_hid_probe(void) {
    if (native_pencil_stage || native_hid_stage != 3 || native_hid_input_meta_status) return;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return;
    qemu_hid_static_init();
    native_qemu_hid_status = OSMetaClass::postModLoad(handle);
    if (native_qemu_hid_status) return;
    native_pencil_stage = 1;
    OSDictionary *matching = IOService::serviceMatching("IOHIDResource");
    IOService *resource = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
    if (!resource) {native_qemu_hid_status = kIOReturnNotFound; return;}
    if ((thePencil = publish(resource, true)) && native_pencil_stage < 2) native_pencil_stage = 2;
    char keyboard[8];
    if (native_fw_cfg_read("opt/org.unixnu/keyboard", keyboard, sizeof keyboard) && keyboard[0] == '1' &&
        (theKeyboard = publish(resource, false)) && native_keyboard_stage < 2) native_keyboard_stage = 2;
    resource->release();
}
