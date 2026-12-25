// SPDX-License-Identifier: BSD-2-Clause-Patent
// The guest's battery: an IOPMPowerSource, the class powerd in the userland builds IOPSCopyPowerSourcesInfo from, which the status bar and
// UIDevice read. A virtual machine has none, and without one iPadOS shows it as nearly empty.
//
// It is full and plugged in until scripts/qemu-battery.py says otherwise, through the kernel's page of the window shared with the Mac
// (SharedWindow.cpp). Without the window it stays as it is. It powers nothing: at 0 % the guest goes on.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/IOPMPrivate.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/thread.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
void battery_static_init(void) __asm__("__GLOBAL__sub_I_Battery.cpp");
void *native_shared_window_page(uint64_t offset, uint64_t bytes);
void native_qemu_battery_probe(void);
volatile uint32_t native_qemu_battery_stage, native_qemu_battery_updates;   // stage: 1 started, 2 class loaded, 3 published
volatile int native_qemu_battery_status;
}

namespace {
constexpr uint64_t kPlace = 0xb000, kMagic = 0x3159524554544142;            // "BATTERY1"
constexpr int kCapacity = 10307, kUnknownTime = 0xffff;                     // mAh, as the 12.9-inch iPad Pro's
struct Box {
    uint64_t magic;            // guest, once it takes requests
    uint32_t request;          // host: a new number asks for the state below
    uint32_t answered;         // guest: the last request handled
    uint32_t percent, external, charging;                                   // host
};
struct State {uint32_t percent; bool external, charging;};
}

class QemuBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(QemuBattery);
    bool told = false, wasExternal = false;
    void number(const char *key, uint32_t value) {
        const OSSymbol *name = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber(value, 32);
        if (name && n) setPSProperty(name, n);
        OSSafeReleaseNULL(name); OSSafeReleaseNULL(n);
    }
    void text(const char *key, const char *value) {
        const OSSymbol *name = OSSymbol::withCString(key), *v = OSSymbol::withCString(value);
        if (name && v) setPSProperty(name, const_cast<OSSymbol *>(v));
        OSSafeReleaseNULL(name); OSSafeReleaseNULL(v);
    }
public:
    void show(const State &s) {
        const int current = s.charging ? 2000 : s.external ? 0 : -1000;     // mA
        const uint32_t left = s.charging ? 100 - s.percent : s.percent;
        setBatteryInstalled(true);
        setExternalConnected(s.external);
        setExternalChargeCapable(s.external);
        setIsCharging(s.charging);
        setMaxCapacity(100);
        setCurrentCapacity(s.percent);
        setVoltage(3700 + s.percent * 6);
        setAmperage(current);
        setCycleCount(1);
        setTimeRemaining(current ? (int)(left * kCapacity / 100 * 60 / (uint32_t)(current < 0 ? -current : current)) : kUnknownTime);
        setAtWarnLevel(!s.external && s.percent <= 20);
        setAtCriticalLevel(!s.external && s.percent <= 5);
        number("FullyCharged", s.external && s.percent == 100);
        number("DesignCapacity", kCapacity);
        number("Temperature", 2500);                                        // hundredths of a degree
        text("Transport", "Internal");
        text("Type", "InternalBattery");
        updateStatus();
        if (!told || wasExternal != s.external)
            if (IOPMrootDomain *domain = IOService::getPMRootDomain())
                domain->receivePowerNotification(kIOPMSetACAdaptorConnected | (s.external ? kIOPMSetValue : 0));
        told = true; wasExternal = s.external;
        native_qemu_battery_updates = native_qemu_battery_updates + 1;
    }
};
OSDefineMetaClassAndStructors(QemuBattery, IOPMPowerSource)

namespace {
QemuBattery *publish() {
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {native_qemu_battery_status = kIOReturnNoResources; return nullptr;}
    battery_static_init();
    native_qemu_battery_status = OSMetaClass::postModLoad(handle);
    if (native_qemu_battery_status) return nullptr;
    native_qemu_battery_stage = 2;
    IOService *domain = IOService::getPMRootDomain();
    QemuBattery *battery = OSTypeAlloc(QemuBattery);
    if (!battery || !battery->init() || !domain || !battery->attach(domain)) {
        OSSafeReleaseNULL(battery);
        native_qemu_battery_status = kIOReturnNotAttached;
        return nullptr;
    }
    if (!battery->start(domain)) {
        battery->detach(domain); battery->release();
        native_qemu_battery_status = kIOReturnError;
        return nullptr;
    }
    battery->setName("QemuBattery");
    battery->show({100, true, false});                                      // complete before powerd can find it
    battery->registerService(kIOServiceSynchronous);
    native_qemu_battery_stage = 3;
    return battery;
}

void follow(void *, wait_result_t) {
    QemuBattery *battery = publish();
    volatile Box *box = battery ? static_cast<volatile Box *>(native_shared_window_page(kPlace, sizeof(Box))) : nullptr;
    if (!box) return;
    box->answered = box->request;
    __asm__ volatile("dmb ish" ::: "memory");
    box->magic = kMagic;
    for (;; IOSleep(500)) {
        const uint32_t request = box->request;
        if (request == box->answered) continue;
        __asm__ volatile("dmb ish" ::: "memory");
        const uint32_t percent = box->percent;
        const bool external = box->external, charging = box->charging;
        battery->show({percent > 100 ? 100 : percent, external, external && charging && percent < 100});
        __asm__ volatile("dmb ish" ::: "memory");
        box->answered = request;
    }
}
}

// After native_shared_window_probe (LegacyDisplayProbe.cpp), before launchd starts powerd.
void native_qemu_battery_probe(void) {
    if (native_qemu_battery_stage) return;
    native_qemu_battery_stage = 1;
    thread_t thread = nullptr;
    native_qemu_battery_status = kernel_thread_start(follow, nullptr, &thread);
    if (!native_qemu_battery_status) thread_deallocate(thread);
}
