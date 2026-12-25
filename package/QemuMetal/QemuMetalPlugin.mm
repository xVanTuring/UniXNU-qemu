// SPDX-License-Identifier: BSD-2-Clause-Patent
// The Metal plugin the original discovery loads from /System/Library/Extensions/QemuMetal.bundle (the addon mount) for
// QemuMetalAccelerator.cpp's accelerator: IOServiceMatching("IOAcceleratorES") -> MetalPluginName -> MetalPluginClassName ->
// initWithAcceleratorPort:. In the render server (backboardd) it opens the accelerator, maps its slot of the window to the Mac write-back
// cacheable, and returns NativeMetal's frontend over QemuMetalRemote.cpp, which the discovery registers; CARenderServer then renders the
// system UI on the Mac's GPU. A process the kernel published a grant for (QemuMetalGrant, run-qemu.py --metal-clients) opens that grant
// instead, which its sandbox would otherwise refuse, and gets a device of its own the same way, in a slot of its own; every other process
// gets nil and keeps the software renderer.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <os/log.h>
#include <utility>
#include <vector>
#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>
#include <unistd.h>
#include "NativeBridgeMetalFrontend.h"

extern "C" void qemu_metal_set_window(void *base, uint64_t bytes);
extern "C" void qemu_metal_add_libraries(Class device);
extern "C" void qemu_metal_answer_gaps(Class cls);
extern "C" bool qemu_metal_answer(const char *selector, uint64_t *value);
extern "C" void qemu_metal_trace_base(Class device);
extern "C" void qemu_metal_give_limits(Class device);
extern "C" void qemu_metal_watch_crashes(void);
extern "C" void qemu_metal_complete_frontend(void *device);
extern "C" void qemu_metal_log(const char *format, ...) __attribute__((format(printf, 1, 2)));

@interface _MTLDevice : NSObject
@end
@interface QemuMetalDevice : _MTLDevice
- (id)initWithAcceleratorPort:(unsigned)port;
@end

// The boot logo (ProgressUI, in backboardd) is laid out for the size MobileGestalt gives and drawn over the whole display. MobileGestalt calls
// the short side the width, as an iPad's panel is upright; this display lies on its side, and the logo came out 1.8 times as wide as high.
//
// The clock of the lock screen (CoverSheetKit, in SpringBoard) has its size and place from the iPad's model, which it tells by the height of
// the upright screen. 1024 points are no iPad's without a home button, and the clock got an unknown device's font over the date. SpringBoard
// loads this plugin only when it draws the wallpaper: for the seconds before, the clock is still laid out as an unknown device's.
namespace {
void (*gCollect)(id, SEL);
void collectDisplayInfo(id window, SEL selector) {
    gCollect(window, selector);
    const Ivar display = class_getInstanceVariable(object_getClass(window), "_displaySize"),
               buffer = class_getInstanceVariable(object_getClass(window), "_framebufferSize");
    if (!display || !buffer) return;
    auto at = [&](Ivar ivar) {return reinterpret_cast<CGSize *>(reinterpret_cast<uint8_t *>((__bridge void *)window) + ivar_getOffset(ivar));};
    CGSize *size = at(display);
    const CGSize actual = *at(buffer);
    qemu_metal_log("boot logo: laid out for %.0fx%.0f on %.0fx%.0f", size->width, size->height, actual.width, actual.height);
    if (actual.width > actual.height && size->width < size->height) *size = actual;
}
CGRect (*gReference)(id, SEL);
long (*gCategory)(id, SEL);
thread_local bool gUpright;
CGRect referenceBounds(id screen, SEL selector) {
    CGRect bounds = gReference(screen, selector);
    if (gUpright && bounds.size.width > bounds.size.height) std::swap(bounds.size.width, bounds.size.height);
    return bounds;
}
long categoryFromScreenSize(id cls, SEL selector) {
    gUpright = true;
    const long category = gCategory(cls, selector);
    gUpright = false;
    return category;
}
template <typename F> void hook(Method method, F &original, IMP with) {
    if (method) original = reinterpret_cast<F>(method_setImplementation(method, with));
}
__attribute__((constructor)) void straightenScreen() {
    if (!strcmp(getprogname(), "backboardd"))
        hook(class_getInstanceMethod(objc_getClass("PUIProgressWindow"), sel_registerName("_collectDisplayInfo")), gCollect,
             reinterpret_cast<IMP>(collectDisplayInfo));
    Class clock = objc_getClass("CSDeviceDetermination"), screen = objc_getClass("UIScreen");
    if (!clock || !screen) return;
    hook(class_getInstanceMethod(screen, sel_registerName("_referenceBounds")), gReference, reinterpret_cast<IMP>(referenceBounds));
    hook(class_getClassMethod(clock, sel_registerName("categoryFromScreenSize")), gCategory, reinterpret_cast<IMP>(categoryFromScreenSize));
    os_log(OS_LOG_DEFAULT, "QemuMetal: the lock screen's clock is laid out for the upright screen");
}
}

namespace {
constexpr uint32_t kOpenType = 0x514d;          // QemuMetalAccelerator.cpp
using OpenFn = kern_return_t (*)(mach_port_t, task_port_t, uint32_t, mach_port_t *);
using CallFn = kern_return_t (*)(mach_port_t, uint32_t, const uint64_t *, uint32_t, uint64_t *, uint32_t *);
using RetainFn = kern_return_t (*)(mach_port_t);
using EntryFn = kern_return_t (*)(mach_port_t, uint64_t *);

void missing(const char *cls, const char *selector) {qemu_metal_log("missing selector: %s %s", cls, selector);}

// The services this process may open: the accelerator for the render server, the grant that names this process for any other (the kernel
// compares the first 16 characters of the name, as proc_selfname gives them), or none. Some sandboxes (WebKit's) hide the grants' names:
// then every grant is one to try, and the kernel opens only the process's own.
std::vector<mach_port_t> candidates(void *iokit, unsigned accelerator) {
    const char *self = getprogname();
    if (!strcmp(self, "backboardd")) return {accelerator};
    // IOKit's objects are Mach ports (io_object_t, io_iterator_t).
    auto matching = (CFMutableDictionaryRef (*)(const char *))dlsym(iokit, "IOServiceMatching");
    auto services = (kern_return_t (*)(mach_port_t, CFDictionaryRef, mach_port_t *))dlsym(iokit, "IOServiceGetMatchingServices");
    auto next = (mach_port_t (*)(mach_port_t))dlsym(iokit, "IOIteratorNext");
    auto property = (CFTypeRef (*)(mach_port_t, CFStringRef, CFAllocatorRef, uint32_t))dlsym(iokit, "IORegistryEntryCreateCFProperty");
    auto release = (kern_return_t (*)(mach_port_t))dlsym(iokit, "IOObjectRelease");
    mach_port_t iterator = MACH_PORT_NULL;
    if (!matching || !services || !next || !property || !release || services(0, matching("QemuMetalGrant"), &iterator) != KERN_SUCCESS)
        return {};
    char name[17] = {};
    strlcpy(name, self, sizeof name);
    std::vector<mach_port_t> found;
    while (mach_port_t grant = next(iterator)) {
        char granted[64] = {};
        if (CFTypeRef value = property(grant, CFSTR("NativeSandboxGrantProcess"), kCFAllocatorDefault, 0)) {
            if (CFGetTypeID(value) == CFStringGetTypeID()) CFStringGetCString((CFStringRef)value, granted, sizeof granted, kCFStringEncodingUTF8);
            CFRelease(value);
        }
        if (!granted[0] || !strncmp(granted, name, 16)) found.push_back(grant);
        else release(grant);
    }
    release(iterator);
    return found;
}

id open(unsigned port) {
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW | RTLD_LOCAL);
    auto serviceOpen = iokit ? (OpenFn)dlsym(iokit, "IOServiceOpen") : nullptr;
    auto call = iokit ? (CallFn)dlsym(iokit, "IOConnectCallScalarMethod") : nullptr;
    auto retain = iokit ? (RetainFn)dlsym(iokit, "IOObjectRetain") : nullptr;
    auto entryID = iokit ? (EntryFn)dlsym(iokit, "IORegistryEntryGetRegistryEntryID") : nullptr;
    if (!serviceOpen || !call || !retain || !entryID) return nil;
    mach_port_t connection = MACH_PORT_NULL;
    for (mach_port_t target : candidates(iokit, port))
        if (serviceOpen(target, mach_task_self(), kOpenType, &connection) == KERN_SUCCESS) break;
        else connection = MACH_PORT_NULL;
    if (!connection) return nil;
    // The discovery releases the accelerator port once this returns; the connection keeps the service.
    retain(port);
    uint64_t window[2] = {};
    uint32_t count = 2;
    if (call(connection, 0, nullptr, 0, window, &count) != KERN_SUCCESS || !window[0]) return nil;
    const uint64_t address = window[0], size = window[1];
    qemu_metal_set_window(reinterpret_cast<void *>(address), size);
    qemu_metal_log("%s[%d]: window of %llu MiB at %llx", getprogname(), getpid(), (unsigned long long)(size >> 20), (unsigned long long)address);
    uint64_t registryID = 0;
    entryID(port, &registryID);
    // The display driver takes plain 8-bit rows (NativeLegacyDisplay): no compressed or 10-bit framebuffer, as on sheng
    // (NativeAdrenoMetalPlugin.mm); the Data seed carries the same preferences for the process's start (build-qemu-metal.py seed).
    setenv("CA_DISABLE_FRAMEBUFFER_COMPRESSION", "1", 1);
    CFPreferencesSetAppValue(CFSTR("CAEnableFramebufferCompression"), kCFBooleanFalse, kCFPreferencesCurrentApplication);
    CFPreferencesSetAppValue(CFSTR("CAEnableIOSurfaceCompression"), kCFBooleanFalse, kCFPreferencesCurrentApplication);
    id device = nil;
    @try {
        device = native_bridge_metal_open(nullptr, nullptr, registryID, missing);
    } @catch (NSException *exception) {
        qemu_metal_log("device refused: %s", exception.reason.UTF8String ?: "?");
        return nil;
    }
    if (!device) {qemu_metal_log("no device"); return nil;}
    qemu_metal_complete_frontend((__bridge void *)device);
    qemu_metal_add_libraries(object_getClass(device));
    qemu_metal_answer_gaps(object_getClass(device));
    qemu_metal_give_limits(object_getClass(device));
    // The frontend withholds the extended-range ten-bit formats, so that the render server keeps an eight-bit framebuffer. Everyone else gets
    // the Mac's answer: a CAMetalLayer of PencilKit's raises without them.
    uint64_t extended = 0;
    if (strcmp(getprogname(), "backboardd") && qemu_metal_answer("supportsExtendedXR10Formats", &extended) && extended)
        class_replaceMethod(object_getClass(device), sel_registerName("supportsExtendedXR10Formats"),
                            imp_implementationWithBlock(^BOOL(id) {return YES;}), "B16@0:8");
    qemu_metal_trace_base(object_getClass(device));
    if (strcmp(getprogname(), "backboardd")) qemu_metal_watch_crashes();
    if (Class objects = objc_getClass("NBObject")) qemu_metal_answer_gaps(objects);
    qemu_metal_log("device %s registered for %s", [device name].UTF8String, getprogname());
    // The frontend's counters and its last refusals, every ten seconds, into the Mac's log.
    pthread_t monitor;
    pthread_create(&monitor, nullptr, [](void *) -> void * {
        pthread_setname_np("qemu-metal status");
        for (;;) {
            sleep(10);
            char status[512];
            native_bridge_metal_status(status, sizeof status);
            qemu_metal_log("status: %s", status);
        }
        return nullptr;
    }, nullptr);
    pthread_detach(monitor);
    return device;
}
}

@implementation QemuMetalDevice
- (id)initWithAcceleratorPort:(unsigned)port {
    self = [super init];
    if (!self || !port) return nil;
    static id device;
    static bool tried;
    @synchronized([QemuMetalDevice class]) {
        if (!tried) {
            tried = true;
            device = open(port);
        }
        return device;
    }
}
@end
