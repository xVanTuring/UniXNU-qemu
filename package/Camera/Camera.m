// SPDX-License-Identifier: BSD-2-Clause-Patent
// The guest's cameras: a camera extension (CoreMediaIO's CMIOExtensionProvider, what iPadOS uses for USB cameras) with a back and a front
// camera whose pictures come from the Mac through the memory window (CameraFeed.h), or are a test picture while the Mac sends none.
//
// mediaserverd finds camera extensions by an XPC event stream that it publishes: a launchd job subscribes with its bundle identifier and
// answers the event with the endpoint of its connection, which CoreMediaIO does. Only launchd's jobs can subscribe, and launchd starts
// only those of its signed cache, so this program is in the place of continuitycaptured (an iPhone's camera for a Mac, which has no use
// here): scripts/build-qemu-metal.py puts it in ngpu/libexec, shown over /usr/libexec by zzyd-native-applications-union.patch. The guest
// helper (GuestAgent.m) starts the job once after boot; from then on launchd starts it whenever mediaserverd looks for cameras.
#import <Accelerate/Accelerate.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreMediaIO/CMIOExtension.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#include <mach/mach_time.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <stdatomic.h>
#include <xpc/xpc.h>
#include "CameraFeed.h"

static const char kStream[] = "com.apple.cmio.registerassistantservice.system-extensions.matching";
static os_log_t gLog;
void xpc_set_event(const char *stream, const char *name, xpc_object_t descriptor);
// The library has it; the iPhone SDK's header says that applications may not use it.
xpc_connection_t machService(const char *name, dispatch_queue_t queue, uint64_t flags) __asm__("_xpc_connection_create_mach_service");

// The window's camera part (QemuMetalAccelerator.cpp, open type kCameraOpenType, through the grant for this program), or null: then there is only the test picture.
static uint8_t *cameraWindow(void) {
    static uint8_t *window;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const uint32_t kCameraOpenType = 0x434d; // 'CM'
        io_iterator_t iterator = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("QemuMetalGrant"), &iterator)) return;
        for (io_service_t service; !window && (service = IOIteratorNext(iterator)); IOObjectRelease(service)) {
            NSString *process = CFBridgingRelease(IORegistryEntryCreateCFProperty(service, CFSTR("NativeSandboxGrantProcess"), NULL, 0));
            if (![process isEqual:@"continuitycaptured"]) continue;
            io_connect_t connection = 0;
            const kern_return_t opened = IOServiceOpen(service, mach_task_self(), kCameraOpenType, &connection);
            uint64_t place[2] = {0};
            uint32_t count = 2;
            if (opened == KERN_SUCCESS && IOConnectCallScalarMethod(connection, 0, NULL, 0, place, &count) == KERN_SUCCESS)
                window = (uint8_t *)(uintptr_t)place[0];
            os_log(gLog, "camera window: open %{public}#x at %{public}#llx, %{public}llu MiB", opened, place[0], place[1] >> 20);
        }
        IOObjectRelease(iterator);
    });
    return window;
}

static uint64_t nanoseconds(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

@interface CameraStream : NSObject <CMIOExtensionStreamSource>
@property(nonatomic) unsigned feed;
@property(nonatomic) CMIOExtensionStream *stream;
@end
@implementation CameraStream {
    NSArray<CMIOExtensionStreamFormat *> *_formats;
    NSUInteger _active;
    CMTime _duration;
    dispatch_queue_t _queue;
    dispatch_source_t _timer;
    unsigned _clients;
    CVPixelBufferPoolRef _pool;
    CVPixelBufferRef _scene;
    size_t _poolWidth, _poolHeight;
    OSType _poolFormat;
    uint64_t _seen, _sent;
}
- (instancetype)initWithFeed:(unsigned)feed {
    if (!(self = [super init])) return nil;
    _feed = feed;
    _duration = CMTimeMake(1, 30);
    _queue = dispatch_queue_create("tech.xvanturing.camera.frames", dispatch_queue_attr_make_with_qos_class(NULL, QOS_CLASS_USER_INTERACTIVE, 0));
    // build-qemu-metal.py CAMERA_FORMATS, in this order: each size in video range, then in full range
    const CMVideoDimensions sizes[] = {{640, 480}, {1280, 720}, {1440, 1080}, {1920, 1080}};
    NSMutableArray *formats = [NSMutableArray array];
    for (unsigned i = 0; i < 2 * sizeof sizes / sizeof *sizes; i++) {
        CMFormatDescriptionRef description = NULL;
        CMVideoFormatDescriptionCreate(NULL, i % 2 ? kCVPixelFormatType_420YpCbCr8BiPlanarFullRange : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                                       sizes[i / 2].width, sizes[i / 2].height, NULL, &description);
        [formats addObject:[CMIOExtensionStreamFormat streamFormatWithFormatDescription:description maxFrameDuration:CMTimeMake(1, 1)
                                                                       minFrameDuration:CMTimeMake(1, 30) validFrameDurations:nil]];
        CFRelease(description);
    }
    _formats = formats;
    _active = 6;
    return self;
}
- (NSArray<CMIOExtensionStreamFormat *> *)formats {return _formats;}
- (NSSet<CMIOExtensionProperty> *)availableProperties {
    return [NSSet setWithObjects:CMIOExtensionPropertyStreamActiveFormatIndex, CMIOExtensionPropertyStreamFrameDuration, CMIOExtensionPropertyStreamMaxFrameDuration, nil];
}
- (CMIOExtensionStreamProperties *)streamPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties error:(NSError **)error {
    CMIOExtensionStreamProperties *answer = [CMIOExtensionStreamProperties streamPropertiesWithDictionary:@{}];
    NSDictionary *duration = CFBridgingRelease(CMTimeCopyAsDictionary(_duration, NULL));
    if ([properties containsObject:CMIOExtensionPropertyStreamActiveFormatIndex]) answer.activeFormatIndex = @(_active);
    if ([properties containsObject:CMIOExtensionPropertyStreamFrameDuration]) answer.frameDuration = duration;
    if ([properties containsObject:CMIOExtensionPropertyStreamMaxFrameDuration]) answer.maxFrameDuration = duration;
    return answer;
}
- (BOOL)setStreamProperties:(CMIOExtensionStreamProperties *)properties error:(NSError **)error {
    if (properties.activeFormatIndex) _active = MIN(properties.activeFormatIndex.unsignedIntegerValue, _formats.count - 1);
    if (properties.frameDuration) {
        const CMTime wanted = CMTimeMakeFromDictionary((__bridge CFDictionaryRef)properties.frameDuration);
        if (CMTIME_IS_NUMERIC(wanted)) _duration = CMTimeMaximum(CMTimeMake(1, 30), CMTimeMinimum(wanted, CMTimeMake(1, 1)));
    }
    os_log(gLog, "camera %{public}u: format %{public}lu, %{public}.2f fps", _feed, (unsigned long)_active, 1 / CMTimeGetSeconds(_duration));
    dispatch_async(_queue, ^{if (self->_timer) [self schedule];});
    return YES;
}
- (BOOL)authorizedToStartStreamForClient:(CMIOExtensionClient *)client {return YES;}
- (void)schedule {
    const uint64_t period = (uint64_t)(CMTimeGetSeconds(_duration) * NSEC_PER_SEC);
    dispatch_source_set_timer(_timer, dispatch_time(DISPATCH_TIME_NOW, 0), period, NSEC_PER_MSEC);
}
- (BOOL)startStreamAndReturnError:(NSError **)error {
    dispatch_sync(_queue, ^{
        if (self->_clients++) return;
        os_log(gLog, "camera %{public}u starts", self->_feed);
        [self want:YES];
        self->_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self->_queue);
        dispatch_source_set_event_handler(self->_timer, ^{@autoreleasepool {[self picture];}});
        [self schedule];
        dispatch_resume(self->_timer);
    });
    return YES;
}
- (BOOL)stopStreamAndReturnError:(NSError **)error {
    dispatch_sync(_queue, ^{
        if (!self->_clients || --self->_clients) return;
        os_log(gLog, "camera %{public}u stops after %{public}llu pictures", self->_feed, self->_sent);
        dispatch_source_cancel(self->_timer);
        self->_timer = nil;
        [self want:NO];
    });
    return YES;
}
- (CameraFeed *)window {
    uint8_t *window = cameraWindow();
    return window ? (CameraFeed *)(window + camera_feed_offset(_feed)) : NULL;
}
- (void)want:(BOOL)wanted {
    CameraFeed *feed = self.window;
    if (feed) feed->wanted = wanted;
}
- (CVPixelBufferRef)newBufferWidth:(size_t)width height:(size_t)height format:(OSType)format CF_RETURNS_RETAINED {
    if (!_pool || _poolWidth != width || _poolHeight != height || _poolFormat != format) {
        CVPixelBufferPoolRelease(_pool);
        _pool = NULL;
        NSDictionary *attributes = @{(id)kCVPixelBufferPixelFormatTypeKey: @(format), (id)kCVPixelBufferWidthKey: @(width),
                                     (id)kCVPixelBufferHeightKey: @(height), (id)kCVPixelBufferIOSurfacePropertiesKey: @{}, (id)kCVPixelBufferMetalCompatibilityKey: @YES};
        CVPixelBufferPoolCreate(NULL, NULL, (__bridge CFDictionaryRef)attributes, &_pool);
        _poolWidth = width;
        _poolHeight = height;
        _poolFormat = format;
    }
    CVPixelBufferRef buffer = NULL;
    if (_pool) CVPixelBufferPoolCreatePixelBuffer(NULL, _pool, &buffer);
    return buffer;
}
// Camera sensors lie across the iPad: held upright, it turns their pictures a quarter clockwise. The upright scene is made in a buffer that
// stands, as high as the sensor's picture is wide, and then turned back into the sensor's.
- (void)turn:(CVPixelBufferRef)scene into:(CVPixelBufferRef)buffer {
    vImage_Buffer from[2], to[2];
    for (size_t plane = 0; plane < 2; plane++) {
        from[plane] = (vImage_Buffer){CVPixelBufferGetBaseAddressOfPlane(scene, plane), CVPixelBufferGetHeightOfPlane(scene, plane),
                                      CVPixelBufferGetWidthOfPlane(scene, plane), CVPixelBufferGetBytesPerRowOfPlane(scene, plane)};
        to[plane] = (vImage_Buffer){CVPixelBufferGetBaseAddressOfPlane(buffer, plane), CVPixelBufferGetHeightOfPlane(buffer, plane),
                                    CVPixelBufferGetWidthOfPlane(buffer, plane), CVPixelBufferGetBytesPerRowOfPlane(buffer, plane)};
    }
    vImageRotate90_Planar8(&from[0], &to[0], kRotate90DegreesCounterClockwise, 0, kvImageNoFlags);
    vImageRotate90_Planar16U(&from[1], &to[1], kRotate90DegreesCounterClockwise, 0, kvImageNoFlags); // a pair of bytes
}
// The newest picture of the Mac into the buffer, cropped to its shape and scaled, or NO without a source.
- (BOOL)copyFeedInto:(CVPixelBufferRef)buffer {
    CameraFeed *feed = self.window;
    if (!feed || feed->magic != CAMERA_FEED_MAGIC) return NO;
    atomic_thread_fence(memory_order_acquire);
    const uint64_t newest = feed->newest;
    const size_t fromWidth = feed->width, fromHeight = feed->height;
    if (!newest || !fromWidth || !fromHeight || fromWidth > CAMERA_FEED_WIDTH || fromHeight > CAMERA_FEED_HEIGHT) return NO;
    const unsigned place = (unsigned)((newest - 1) % CAMERA_FEED_PICTURES);
    feed->held = place + 1;
    atomic_thread_fence(memory_order_seq_cst);
    const uint8_t *luma = (const uint8_t *)feed + camera_feed_picture(feed, place), *chroma = luma + fromWidth * fromHeight;
    const size_t width = CVPixelBufferGetWidth(buffer), height = CVPixelBufferGetHeight(buffer);
    // The largest part of the source with the shape of the buffer, in the middle.
    size_t partWidth = fromWidth, partHeight = fromWidth * height / width;
    if (partHeight > fromHeight) {partHeight = fromHeight; partWidth = fromHeight * width / height;}
    const size_t left = (fromWidth - partWidth) / 2 & ~(size_t)1, top = (fromHeight - partHeight) / 2 & ~(size_t)1;
    uint8_t *toLuma = CVPixelBufferGetBaseAddressOfPlane(buffer, 0), *toChroma = CVPixelBufferGetBaseAddressOfPlane(buffer, 1);
    const size_t lumaRow = CVPixelBufferGetBytesPerRowOfPlane(buffer, 0), chromaRow = CVPixelBufferGetBytesPerRowOfPlane(buffer, 1);
    if (partWidth == width && partHeight == height) {
        for (size_t y = 0; y < height; y++) memcpy(toLuma + y * lumaRow, luma + (top + y) * fromWidth + left, width);
        for (size_t y = 0; y < height / 2; y++) memcpy(toChroma + y * chromaRow, chroma + (top / 2 + y) * fromWidth + left, width);
    } else {
        const vImage_Buffer from[2] = {{(void *)(luma + top * fromWidth + left), partHeight, partWidth, fromWidth},
                                       {(void *)(chroma + top / 2 * fromWidth + left), partHeight / 2, partWidth / 2, fromWidth}};
        const vImage_Buffer to[2] = {{toLuma, height, width, lumaRow}, {toChroma, height / 2, width / 2, chromaRow}};
        vImageScale_Planar8(&from[0], &to[0], NULL, kvImageNoFlags);
        vImageScale_CbCr8(&from[1], &to[1], NULL, kvImageNoFlags);
    }
    feed->held = 0;
    feed->taken = newest;
    _seen = newest;
    return YES;
}
// Colour bars, a grey ramp below them, and a white line that crosses the picture once in four seconds; the front camera's are mirrored.
- (void)testPictureInto:(CVPixelBufferRef)buffer {
    static const uint8_t bars[8][3] = {{235, 128, 128}, {210, 16, 146}, {170, 166, 16}, {145, 54, 34}, {106, 202, 222}, {81, 90, 240}, {41, 240, 110}, {24, 128, 128}};
    const size_t width = CVPixelBufferGetWidth(buffer), height = CVPixelBufferGetHeight(buffer);
    uint8_t *luma = CVPixelBufferGetBaseAddressOfPlane(buffer, 0), *chroma = CVPixelBufferGetBaseAddressOfPlane(buffer, 1);
    const size_t lumaRow = CVPixelBufferGetBytesPerRowOfPlane(buffer, 0), chromaRow = CVPixelBufferGetBytesPerRowOfPlane(buffer, 1);
    const size_t line = (size_t)(nanoseconds() / 1000000 % 4000 * width / 4000);
    for (size_t y = 0; y < height; y++) {
        uint8_t *row = luma + y * lumaRow;
        const BOOL ramp = y >= height * 3 / 4;
        for (size_t x = 0; x < width; x++) {
            const size_t bar = _feed ? 7 - x * 8 / width : x * 8 / width;
            row[x] = ramp ? (uint8_t)(x * 255 / width) : bars[bar][0];
            if (x - line < width / 160) row[x] = 255;
        }
    }
    for (size_t y = 0; y < height / 2; y++) {
        uint8_t *row = chroma + y * chromaRow;
        const BOOL ramp = y * 2 >= height * 3 / 4;
        for (size_t x = 0; x < width / 2; x++) {
            const size_t bar = _feed ? 7 - x * 16 / width : x * 16 / width;
            const BOOL plain = ramp || x * 2 - line < width / 160;
            row[2 * x] = plain ? 128 : bars[bar][1];
            row[2 * x + 1] = plain ? 128 : bars[bar][2];
        }
    }
}
// Full range, in which every picture is made, to video range, in place.
- (void)videoRange:(CVPixelBufferRef)buffer {
    static Pixel_8 tables[2][256];
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (int i = 0; i < 256; i++) {
            tables[0][i] = (Pixel_8)(16 + (i * 219 + 127) / 255);
            tables[1][i] = (Pixel_8)(128 + ((i - 128) * 224) / 255);
        }
    });
    for (size_t plane = 0; plane < 2; plane++) {
        const vImage_Buffer bytes = {CVPixelBufferGetBaseAddressOfPlane(buffer, plane), CVPixelBufferGetHeightOfPlane(buffer, plane),
                                     CVPixelBufferGetWidthOfPlane(buffer, plane) << plane, CVPixelBufferGetBytesPerRowOfPlane(buffer, plane)};
        vImageTableLookUp_Planar8(&bytes, &bytes, tables[plane], kvImageNoFlags);
    }
}
- (void)picture {
    CMFormatDescriptionRef active = _formats[_active].formatDescription;
    const CMVideoDimensions size = CMVideoFormatDescriptionGetDimensions(active);
    const OSType format = CMFormatDescriptionGetMediaSubType(active);
    CVPixelBufferRef buffer = [self newBufferWidth:(size_t)size.width height:(size_t)size.height format:format];
    if (!buffer) return;
    if (!_scene || CVPixelBufferGetWidth(_scene) != (size_t)size.height || CVPixelBufferGetHeight(_scene) != (size_t)size.width) {
        CVPixelBufferRelease(_scene);
        _scene = NULL;
        CVPixelBufferCreate(NULL, (size_t)size.height, (size_t)size.width, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &_scene);
        if (_scene) CVPixelBufferLockBaseAddress(_scene, 0); // this program's own memory, for good
    }
    if (!_scene) {CVPixelBufferRelease(buffer); return;}
    CVPixelBufferLockBaseAddress(buffer, 0);
    if (![self copyFeedInto:_scene]) [self testPictureInto:_scene];
    [self turn:_scene into:buffer];
    if (format == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange) [self videoRange:buffer];
    CVPixelBufferUnlockBaseAddress(buffer, 0);
    CVBufferSetAttachment(buffer, kCVImageBufferColorPrimariesKey, kCVImageBufferColorPrimaries_ITU_R_709_2, kCVAttachmentMode_ShouldPropagate);
    CVBufferSetAttachment(buffer, kCVImageBufferTransferFunctionKey, kCVImageBufferTransferFunction_ITU_R_709_2, kCVAttachmentMode_ShouldPropagate);
    CVBufferSetAttachment(buffer, kCVImageBufferYCbCrMatrixKey, kCVImageBufferYCbCrMatrix_ITU_R_709_2, kCVAttachmentMode_ShouldPropagate);
    CMFormatDescriptionRef description = NULL;
    CMSampleBufferRef sample = NULL;
    const uint64_t now = nanoseconds();
    const CMSampleTimingInfo timing = {.duration = _duration, .presentationTimeStamp = CMClockGetTime(CMClockGetHostTimeClock()), .decodeTimeStamp = kCMTimeInvalid};
    CMVideoFormatDescriptionCreateForImageBuffer(NULL, buffer, &description);
    if (description) CMSampleBufferCreateReadyWithImageBuffer(NULL, buffer, description, &timing, &sample);
    if (sample) {
        [_stream sendSampleBuffer:sample discontinuity:CMIOExtensionStreamDiscontinuityFlagNone hostTimeInNanoseconds:now];
        _sent++;
        CFRelease(sample);
    }
    if (description) CFRelease(description);
    CVPixelBufferRelease(buffer);
}
@end

@interface Camera : NSObject <CMIOExtensionDeviceSource>
@property(nonatomic) CMIOExtensionDevice *device;
@property(nonatomic) CameraStream *source;
@end
@implementation Camera
- (instancetype)initWithFeed:(unsigned)feed name:(NSString *)name identifier:(NSString *)identifier stream:(NSString *)streamIdentifier {
    if (!(self = [super init])) return nil;
    _device = [[CMIOExtensionDevice alloc] initWithLocalizedName:name deviceID:[[NSUUID alloc] initWithUUIDString:identifier] source:self];
    _source = [[CameraStream alloc] initWithFeed:feed];
    _source.stream = [[CMIOExtensionStream alloc] initWithLocalizedName:name streamID:[[NSUUID alloc] initWithUUIDString:streamIdentifier]
                                                              direction:CMIOExtensionStreamDirectionSource clockType:CMIOExtensionStreamClockTypeHostTime source:_source];
    NSError *error = nil;
    if (![_device addStream:_source.stream error:&error]) os_log_error(gLog, "no stream: %{public}@", error);
    return self;
}
- (NSSet<CMIOExtensionProperty> *)availableProperties {
    return [NSSet setWithObjects:CMIOExtensionPropertyDeviceModel, CMIOExtensionPropertyDeviceTransportType, nil];
}
- (CMIOExtensionDeviceProperties *)devicePropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties error:(NSError **)error {
    CMIOExtensionDeviceProperties *answer = [CMIOExtensionDeviceProperties devicePropertiesWithDictionary:@{}];
    if ([properties containsObject:CMIOExtensionPropertyDeviceModel]) answer.model = @"UniXNU QEMU Camera";
    if ([properties containsObject:CMIOExtensionPropertyDeviceTransportType]) answer.transportType = @((uint32_t)'usb ');
    return answer;
}
- (BOOL)setDeviceProperties:(CMIOExtensionDeviceProperties *)properties error:(NSError **)error {return YES;}
@end

@interface Provider : NSObject <CMIOExtensionProviderSource>
@end
@implementation Provider
- (BOOL)connectClient:(CMIOExtensionClient *)client error:(NSError **)error {
    os_log(gLog, "client %{public}d", client.pid);
    return YES;
}
- (void)disconnectClient:(CMIOExtensionClient *)client {}
- (NSSet<CMIOExtensionProperty> *)availableProperties {return [NSSet setWithObject:CMIOExtensionPropertyProviderManufacturer];}
- (CMIOExtensionProviderProperties *)providerPropertiesForProperties:(NSSet<CMIOExtensionProperty> *)properties error:(NSError **)error {
    CMIOExtensionProviderProperties *answer = [CMIOExtensionProviderProperties providerPropertiesWithDictionary:@{}];
    if ([properties containsObject:CMIOExtensionPropertyProviderManufacturer]) answer.manufacturer = @"UniXNU";
    return answer;
}
- (BOOL)setProviderProperties:(CMIOExtensionProviderProperties *)properties error:(NSError **)error {return YES;}
@end

// CoreMediaIO asks the privacy service about each client before a stream starts. The one client is mediaserverd, which has already asked it
// about the application, and this program has no part in that service's list.
static long authorized(id self, SEL _cmd) {return 3;}

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t size);

int main(void) {
    @autoreleasepool {
        gLog = os_log_create("tech.xvanturing.camera", "service");
        os_log(gLog, "camera service as %{public}@", NSBundle.mainBundle.bundleIdentifier);
        // The job has the memory limit of the small service whose place this one takes, less than the pictures in flight need.
        const struct {int32_t active; uint32_t activeKind; int32_t inactive; uint32_t inactiveKind;} limits = {150, 0, 150, 0}; // MiB
        if (memorystatus_control(7 /* MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES */, getpid(), 0, (void *)&limits, sizeof limits))
            os_log_error(gLog, "memory limit: %{public}s", strerror(errno));
        // The job's own service, only a way to start it: every message is ignored.
        xpc_connection_t service = machService("com.apple.continuitycaptured", dispatch_get_main_queue(), 1 /* listener */);
        xpc_connection_set_event_handler(service, ^(xpc_object_t peer) {
            if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
            xpc_connection_set_event_handler(peer, ^(xpc_object_t message) {});
            xpc_connection_resume(peer);
        });
        xpc_connection_resume(service);

        Class client = [CMIOExtensionClient class];
        if (!class_replaceMethod(client, sel_registerName("cameraAuthorizationStatus"), (IMP)authorized, "q@:")) os_log_error(gLog, "no camera authorisation to answer");
        static Provider *source;
        static CMIOExtensionProvider *provider;
        static NSArray<Camera *> *cameras;
        source = [Provider new];
        provider = [CMIOExtensionProvider providerWithSource:source clientQueue:nil];
        cameras = @[[[Camera alloc] initWithFeed:0 name:@"Back Camera" identifier:@"7D2C6B0A-5C1E-4C0B-9B53-51454D550001" stream:@"7D2C6B0A-5C1E-4C0B-9B53-51454D550011"],
                    [[Camera alloc] initWithFeed:1 name:@"Front Camera" identifier:@"7D2C6B0A-5C1E-4C0B-9B53-51454D550002" stream:@"7D2C6B0A-5C1E-4C0B-9B53-51454D550012"]];
        for (Camera *camera in cameras) {
            NSError *error = nil;
            if (![provider addDevice:camera.device error:&error]) os_log_error(gLog, "no device: %{public}@", error);
        }
        [CMIOExtensionProvider startServiceWithProvider:provider];
        xpc_object_t descriptor = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(descriptor, "CMIOExtensionBundleIdentifier", NSBundle.mainBundle.bundleIdentifier.UTF8String);
        xpc_set_event(kStream, "tech.xvanturing.camera", descriptor);
        os_log(gLog, "subscribed");
    }
    CFRunLoopRun();
    return 0;
}
