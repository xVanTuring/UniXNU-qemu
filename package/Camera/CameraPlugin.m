// SPDX-License-Identifier: BSD-2-Clause-Patent
// The capture plug-in that mediaserverd loads for the camera driver AppleH16CamIn (QemuMetalAccelerator.cpp), at
// /System/Library/MediaCapture/H16ISP.mediacapture (zzyd-native-applications-union.patch shows it there). There is no image signal processor
// to drive: the pictures come from the camera service, a camera extension (Camera.m).
//
// mediaserverd lists its cameras as it starts, from the table that build-qemu-metal.py camera_sources writes, and drops those whose device
// it does not know. The extension reports a moment later, too late for that, and then only as an external camera. The plug-in is loaded
// before the list is made, so the devices of the extension are among those the system knows from the start; one that a program opens
// before the extension has reported is refused, as a camera in use would be.
#import <Foundation/Foundation.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>

// The two cameras of camera_sources: their names in AVFoundation, those of every iPad, and their devices in the extension.
static NSDictionary<NSString *, NSString *> *cameras(void) {
    return @{@"com.apple.avfoundation.avcapturedevice.built-in_video:0": @"7D2C6B0A-5C1E-4C0B-9B53-51454D550001",
             @"com.apple.avfoundation.avcapturedevice.built-in_video:1": @"7D2C6B0A-5C1E-4C0B-9B53-51454D550002"};
}

static NSArray *(*gDeviceIDs)(id, SEL);
static NSArray *deviceIDs(id self, SEL _cmd) {
    NSMutableArray *known = [NSMutableArray arrayWithArray:gDeviceIDs(self, _cmd) ?: @[]];
    for (NSString *device in cameras().allValues)
        if (![known containsObject:device]) [known addObject:device];
    return known;
}

// A stream of an extension has its device's identifier for a name.
static NSArray *(*gCopyStreams)(id, SEL, NSArray *, id, int *) NS_RETURNS_RETAINED;
static NSArray *copyStreams(id self, SEL _cmd, NSArray *names, id device, int *error) NS_RETURNS_RETAINED;
static NSArray *copyStreams(id self, SEL _cmd, NSArray *names, id device, int *error) {
    NSMutableArray *devices = [NSMutableArray array];
    for (NSString *name in names) [devices addObject:cameras()[name] ?: name];
    return gCopyStreams(self, _cmd, devices, device, error);
}

// The number of a format in the extension's list (Camera.m). For each entry of the table, which is in video range, mediaserverd offers one of
// the same number in full range as well, since a camera's processor would convert; the extension's full range format is the next one.
static int (*gFormatIndex)(id, SEL);
static int formatIndex(id self, SEL _cmd) {
    const int index = gFormatIndex(self, _cmd);
    const SEL pixels = sel_registerName("format");
    return index % 2 == 0 && ((OSType (*)(id, SEL))objc_msgSend)(self, pixels) == '420f' ? index + 1 : index;
}

// What the plug-in of a real camera driver exports: makes the device "Default".
__attribute__((visibility("default"))) int H16ISPCaptureDeviceCreate(CFAllocatorRef allocator, void *options, void **device);
int H16ISPCaptureDeviceCreate(CFAllocatorRef allocator, void *options, void **device) {
    if (device) *device = NULL;
    return -12786; // no such device
}

__attribute__((constructor)) static void loaded(void) {
    Class vendor = objc_getClass("BWFigCaptureDeviceVendor");
    Method identifiers = class_getInstanceMethod(vendor, sel_registerName("deviceIDs"));
    Method streams = class_getInstanceMethod(vendor, sel_registerName("copyStreamsWithUniqueIDs:forDevice:error:"));
    Class format = objc_getClass("FigCaptureSourceVideoFormat");
    Method number = class_getInstanceMethod(format, sel_registerName("formatIndex"));
    const bool known = identifiers && streams && number && class_getInstanceMethod(format, sel_registerName("format"));
    if (known) {
        gDeviceIDs = (NSArray *(*)(id, SEL))method_setImplementation(identifiers, (IMP)deviceIDs);
        gCopyStreams = (__typeof__(gCopyStreams))method_setImplementation(streams, (IMP)copyStreams);
        gFormatIndex = (int (*)(id, SEL))method_setImplementation(number, (IMP)formatIndex);
    }
    os_log(os_log_create("tech.xvanturing.camera", "plugin"), "camera plug-in in %{public}s: %{public}s", getprogname(),
           known ? "ready" : "this OS lists its cameras in another way");
}
