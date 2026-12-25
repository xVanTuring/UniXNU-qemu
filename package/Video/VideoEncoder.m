// SPDX-License-Identifier: BSD-2-Clause-Patent
// The guest's video encoder, H.264 and HEVC: a plug-in for VideoToolbox that hands each picture to the encoder of the Mac (VideoHost.m) through
// a channel of the memory window (VideoWire.h).
//
// iPadOS's own encoders drive a chip that is not here. VideoToolbox loads its encoders from a fixed list of files the first time a process asks
// for one; ExampleIPB.videoencoder is on that list and not in the system, so this is built under that name and shown over the empty
// /System/Library/VideoEncoders (zzyd-native-applications-union.patch), for every process that makes films. The interface of an encoder is
// private: it is that of VideoToolbox's own example (TestIPBVideoEncoder in the same framework), which the structures below follow.
//
// With VIDEO_CHECK it is part of a program for the Mac, whose VideoToolbox has the same interface (VideoCheck.m).
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <VideoToolbox/VideoToolbox.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include "../Camera/CameraFeed.h"
#include "VideoWire.h"

// ---- VideoToolbox and CoreMedia, as in iPadOS 17.7 ----
typedef const void *Object, *EncoderSession, *EncoderFrame;
typedef struct {
    uintptr_t version, storage;
    void *equal;
    OSStatus (*invalidate)(Object);
    void (*finalize)(Object);
    CFStringRef (*copyDescription)(Object);
    OSStatus (*copyProperty)(Object, CFStringRef, CFAllocatorRef, void *);
    OSStatus (*setProperty)(Object, CFStringRef, CFTypeRef);
    void *rest[6];
} BaseClass;
typedef struct {
    uintptr_t version;
    OSStatus (*start)(Object, EncoderSession, CMVideoDimensions);
    OSStatus (*encode)(Object, EncoderFrame, CVPixelBufferRef, const CMTime *, const CMTime *, CFDictionaryRef, VTEncodeInfoFlags *);
    OSStatus (*complete)(Object, const CMTime *);
    OSStatus (*copySupported)(Object, CFDictionaryRef *);
    void *rest[10];
} EncoderClass;
typedef struct {void *reserved; const BaseClass *base; const EncoderClass *encoder;} Table;
typedef OSStatus (*CreateInstance)(CMVideoCodecType, CFAllocatorRef, Object *);
OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType codec, CFDictionaryRef information, CreateInstance create);
CFTypeID VTVideoEncoderGetClassID(void);
OSStatus VTEncoderSessionSetPixelBufferAttributes(EncoderSession session, CFDictionaryRef attributes);
OSStatus VTEncoderSessionCreateVideoFormatDescription(EncoderSession session, CMVideoCodecType codec, int32_t width, int32_t height,
                                                      CFDictionaryRef extensions, CMVideoFormatDescriptionRef *description);
OSStatus VTEncoderSessionEmitEncodedFrame(EncoderSession session, EncoderFrame frame, OSStatus status, VTEncodeInfoFlags flags, CMSampleBufferRef sample);
OSStatus CMDerivedObjectCreate(CFAllocatorRef allocator, const Table *table, CFTypeID class, Object *object);
void *CMBaseObjectGetDerivedStorage(Object object);

static os_log_t logger(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{log = os_log_create("tech.xvanturing.videoencoder", "encoder");});
    return log;
}

// ---- the channel ----
#ifdef VIDEO_CHECK
VideoChannel *videoCheckChannel(void);
static VideoChannel *openChannel(io_connect_t *connection) {*connection = 1; return videoCheckChannel();}
static void closeChannel(io_connect_t connection) {(void)connection;}
#else
static VideoChannel *openAt(io_service_t service, io_connect_t *connection) {
    const uint32_t kVideoOpenType = 0x5645;   // 'VE' (QemuMetalAccelerator.cpp)
    const kern_return_t opened = IOServiceOpen(service, mach_task_self(), kVideoOpenType, connection);
    if (opened != KERN_SUCCESS) {os_log(logger(), "%{public}s: no connection: %{public}#x", getprogname(), opened); return NULL;}
    uint64_t place[2] = {0};
    uint32_t count = 2;
    if (IOConnectCallScalarMethod(*connection, 0, NULL, 0, place, &count) == KERN_SUCCESS && place[1] == QM_VIDEO_CHANNEL_BYTES)
        return (VideoChannel *)(uintptr_t)place[0];
    IOServiceClose(*connection);
    return NULL;
}
// The grant for this program if the kernel has one (run-qemu.py --metal-clients), or the accelerator itself, which other sandboxes allow.
static VideoChannel *openChannel(io_connect_t *connection) {
    char self[17] = {0};
    strlcpy(self, getprogname(), sizeof self);
    VideoChannel *channel = NULL;
    for (int accelerator = 0; !channel && accelerator < 2; accelerator++) {
        io_iterator_t iterator = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(accelerator ? "AGXAccelerator" : "QemuMetalGrant"), &iterator)) continue;
        for (io_service_t service; !channel && (service = IOIteratorNext(iterator)); IOObjectRelease(service)) {
            NSString *process = accelerator ? nil : CFBridgingRelease(IORegistryEntryCreateCFProperty(service, CFSTR("NativeSandboxGrantProcess"), NULL, 0));
            if (accelerator || ([process isKindOfClass:NSString.class] && !strncmp(process.UTF8String, self, 16))) channel = openAt(service, connection);
        }
        IOObjectRelease(iterator);
    }
    return channel;
}
static void closeChannel(io_connect_t connection) {IOServiceClose(connection);}
#endif

typedef struct {
    CMVideoCodecType codec;
    CMVideoDimensions size;
    EncoderSession session;
    pthread_mutex_t lock;
    VideoChannel *channel;
    io_connect_t connection;
    CFMutableDictionaryRef settings, changed;   // all that were set, and those that the Mac does not know yet
    CMVideoFormatDescriptionRef description;
    uint64_t frames;
} Encoder;
#define ENCODER(object) ((Encoder *)CMBaseObjectGetDerivedStorage(object))

// One request to the Mac; the lock is held. It answers when it is done.
static OSStatus request(Encoder *encoder, uint32_t operation) {
    VideoChannel *channel = encoder->channel;
    if (!channel || channel->magic != QM_VIDEO_MAGIC) return kVTVideoEncoderMalfunctionErr;
    channel->operation = operation;
    channel->settings = 0;
    if (operation != QM_VIDEO_END && CFDictionaryGetCount(encoder->changed)) @autoreleasepool {
        NSData *list = [NSPropertyListSerialization dataWithPropertyList:(__bridge NSDictionary *)encoder->changed format:NSPropertyListBinaryFormat_v1_0
                                                                 options:0 error:NULL];
        if (list && list.length <= QM_VIDEO_SETTINGS_BYTES) {
            memcpy((uint8_t *)channel + QM_VIDEO_SETTINGS, list.bytes, list.length);
            channel->settings = (uint32_t)list.length;
        }
        CFDictionaryRemoveAllValues(encoder->changed);
    }
    const uint64_t number = channel->answered + 1;
    atomic_thread_fence(memory_order_seq_cst);
    channel->request = number;
    for (uint64_t began = clock_gettime_nsec_np(CLOCK_UPTIME_RAW), now = began; channel->answered != number; now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) {
        if (now - began > 10 * NSEC_PER_SEC || channel->magic != QM_VIDEO_MAGIC) {
            os_log_error(logger(), "the Mac does not answer (operation %u)", operation);
            encoder->channel = NULL;             // a late answer must not be taken for a later request's
            return kVTVideoEncoderMalfunctionErr;
        }
        usleep(now - began < NSEC_PER_SEC / 20 ? 200 : 2000);
    }
    atomic_thread_fence(memory_order_seq_cst);
    return channel->status;
}

// ---- properties ----
// What VTCompressionSession.h has for these codecs; the Mac's encoder takes them or refuses (its log says which).
static CFDictionaryRef supported(void) {
    static CFDictionaryRef all;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSDictionary *any = @{(id)kVTPropertyReadWriteStatusKey: (id)kVTPropertyReadWriteStatus_ReadWrite};
        NSMutableDictionary *found = [NSMutableDictionary dictionary];
        for (id key in @[(id)kVTCompressionPropertyKey_MaxKeyFrameInterval, (id)kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                         (id)kVTCompressionPropertyKey_AllowTemporalCompression, (id)kVTCompressionPropertyKey_AllowFrameReordering,
                         (id)kVTCompressionPropertyKey_AverageBitRate, (id)kVTCompressionPropertyKey_DataRateLimits, (id)kVTCompressionPropertyKey_Quality,
                         (id)kVTCompressionPropertyKey_ProfileLevel, (id)kVTCompressionPropertyKey_H264EntropyMode, (id)kVTCompressionPropertyKey_MaxFrameDelayCount,
                         (id)kVTCompressionPropertyKey_RealTime, (id)kVTCompressionPropertyKey_ExpectedFrameRate, (id)kVTCompressionPropertyKey_ExpectedDuration,
                         (id)kVTCompressionPropertyKey_SourceFrameCount, (id)kVTCompressionPropertyKey_BaseLayerFrameRate, (id)kVTCompressionPropertyKey_AllowOpenGOP,
                         (id)kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality, (id)kVTCompressionPropertyKey_MaximizePowerEfficiency,
                         (id)kVTCompressionPropertyKey_ConstantBitRate, (id)kVTCompressionPropertyKey_MaxAllowedFrameQP, (id)kVTCompressionPropertyKey_MinAllowedFrameQP,
                         (id)kVTCompressionPropertyKey_MaxH264SliceBytes, (id)kVTCompressionPropertyKey_ColorPrimaries, (id)kVTCompressionPropertyKey_TransferFunction,
                         (id)kVTCompressionPropertyKey_YCbCrMatrix, (id)kVTCompressionPropertyKey_ICCProfile, (id)kVTCompressionPropertyKey_CleanAperture,
                         (id)kVTCompressionPropertyKey_PixelAspectRatio, (id)kVTCompressionPropertyKey_FieldCount, (id)kVTCompressionPropertyKey_FieldDetail,
                         (id)kVTCompressionPropertyKey_ProgressiveScan]) found[key] = any;
        found[(id)kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder] = @{(id)kVTPropertyReadWriteStatusKey: (id)kVTPropertyReadWriteStatus_ReadOnly};
        all = CFBridgingRetain(found);
    });
    return all;
}
static OSStatus copySupported(Object object, CFDictionaryRef *found) {
    if (!found) return kVTParameterErr;
    *found = CFRetain(supported());
    return noErr;
}
static OSStatus setProperty(Object object, CFStringRef key, CFTypeRef value) {
    if (!key || !CFDictionaryContainsKey(supported(), key)) return kVTPropertyNotSupportedErr;
    if (CFEqual(key, kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder)) return kVTPropertyReadOnlyErr;
    Encoder *encoder = ENCODER(object);
    pthread_mutex_lock(&encoder->lock);
    if (!value || value == kCFNull) CFDictionaryRemoveValue(encoder->settings, key);
    else {
        CFDictionarySetValue(encoder->settings, key, value);
        if (CFPropertyListIsValid(value, kCFPropertyListBinaryFormat_v1_0)) CFDictionarySetValue(encoder->changed, key, value);
    }
    pthread_mutex_unlock(&encoder->lock);
    return noErr;
}
static OSStatus copyProperty(Object object, CFStringRef key, CFAllocatorRef allocator, void *to) {
    if (!key || !to) return kVTParameterErr;
    Encoder *encoder = ENCODER(object);
    CFTypeRef value = NULL;
    pthread_mutex_lock(&encoder->lock);
    if (CFEqual(key, kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder)) value = kCFBooleanTrue;
    else if (CFEqual(key, kVTCompressionPropertyKey_AllowFrameReordering)) value = kCFBooleanFalse;
    else value = CFDictionaryGetValue(encoder->settings, key);
    if (value) CFRetain(value);
    pthread_mutex_unlock(&encoder->lock);
    *(CFTypeRef *)to = value;
    return value ? noErr : kVTPropertyNotSupportedErr;
}

// ---- pictures ----
static OSStatus start(Object object, EncoderSession session, CMVideoDimensions size) {
    Encoder *encoder = ENCODER(object);
    if (size.width < 16 || size.height < 16 || qm_video_picture_bytes((uint32_t)size.width, (uint32_t)size.height) > QM_VIDEO_INPUT_BYTES)
        return kVTParameterErr;
    encoder->session = session;
    encoder->size = size;
    // VideoToolbox converts whatever comes to one of these.
    const OSStatus status = VTEncoderSessionSetPixelBufferAttributes(session, (__bridge CFDictionaryRef)@{
        (id)kCVPixelBufferPixelFormatTypeKey: @[@(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange), @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)],
        (id)kCVPixelBufferWidthKey: @(size.width), (id)kCVPixelBufferHeightKey: @(size.height), (id)kCVPixelBufferIOSurfacePropertiesKey: @{}});
    os_log(logger(), "%{public}s: %{public}d x %{public}d, %{public}d", getprogname(), size.width, size.height, status);
    return status;
}

// The session starts on the Mac with the first picture, whose format is known then, and again when the format changes.
static OSStatus begin(Encoder *encoder, OSType format) {
    VideoChannel *channel = encoder->channel;
    channel->codec = encoder->codec;
    channel->width = (uint32_t)encoder->size.width;
    channel->height = (uint32_t)encoder->size.height;
    channel->format = format;
    CFRelease(encoder->changed);
    encoder->changed = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    [(__bridge NSDictionary *)encoder->settings enumerateKeysAndObjectsUsingBlock:^(id key, id value, BOOL *stop) {
        if (CFPropertyListIsValid((__bridge CFTypeRef)value, kCFPropertyListBinaryFormat_v1_0))
            CFDictionarySetValue(encoder->changed, (__bridge CFTypeRef)key, (__bridge CFTypeRef)value);
    }];
    return request(encoder, QM_VIDEO_START);
}

static OSStatus describe(Encoder *encoder) {
    VideoChannel *channel = encoder->channel;
    if (!channel->parameters) return encoder->description ? noErr : kVTVideoEncoderMalfunctionErr;
    if (encoder->description) CFRelease(encoder->description);
    encoder->description = NULL;
    NSData *parameters = [NSData dataWithBytes:(uint8_t *)channel + QM_VIDEO_OUTPUT length:channel->parameters];
    return VTEncoderSessionCreateVideoFormatDescription(encoder->session, encoder->codec, encoder->size.width, encoder->size.height, (__bridge CFDictionaryRef)@{
        (id)kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms: @{encoder->codec == kCMVideoCodecType_HEVC ? @"hvcC" : @"avcC": parameters}},
        &encoder->description);
}

static OSStatus sampleOf(Encoder *encoder, const CMTime *time, const CMTime *duration, CMSampleBufferRef *sample) {
    VideoChannel *channel = encoder->channel;
    OSStatus status = describe(encoder);
    if (status) return status;
    CMBlockBufferRef block = NULL;
    const size_t bytes = channel->bytes;
    status = CMBlockBufferCreateWithMemoryBlock(NULL, NULL, bytes, NULL, NULL, 0, bytes, kCMBlockBufferAssureMemoryNowFlag, &block);
    if (!status) status = CMBlockBufferReplaceDataBytes((uint8_t *)channel + QM_VIDEO_OUTPUT + channel->parameters, block, 0, bytes);
    const CMSampleTimingInfo timing = {.duration = *duration, .presentationTimeStamp = *time, .decodeTimeStamp = kCMTimeInvalid};
    if (!status) status = CMSampleBufferCreateReady(NULL, block, encoder->description, 1, 1, &timing, 1, &bytes, sample);
    if (block) CFRelease(block);
    if (status) return status;
    CFMutableDictionaryRef attachments = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(CMSampleBufferGetSampleAttachmentsArray(*sample, true), 0);
    if (!channel->isKey) CFDictionarySetValue(attachments, kCMSampleAttachmentKey_NotSync, kCFBooleanTrue);
    CFDictionarySetValue(attachments, kCMSampleAttachmentKey_DependsOnOthers, channel->isKey ? kCFBooleanFalse : kCFBooleanTrue);
    if (channel->disposable) CFDictionarySetValue(attachments, kCMSampleAttachmentKey_IsDependedOnByOthers, kCFBooleanFalse);
    return noErr;
}

static void copyPicture(uint8_t *to, CVPixelBufferRef picture, CMVideoDimensions size) {
    for (size_t plane = 0; plane < 2; plane++) {
        const uint8_t *from = CVPixelBufferGetBaseAddressOfPlane(picture, plane);
        const size_t row = CVPixelBufferGetBytesPerRowOfPlane(picture, plane), rows = plane ? (size_t)(size.height + 1) / 2 : (size_t)size.height;
        const size_t width = plane ? (size_t)(size.width + 1) / 2 * 2 : (size_t)size.width;
        if (row == width) {memcpy(to, from, row * rows); to += row * rows; continue;}
        for (size_t y = 0; y < rows; y++, to += width) memcpy(to, from + y * row, width);
    }
}

static OSStatus encode(Object object, EncoderFrame frame, CVPixelBufferRef picture, const CMTime *time, const CMTime *duration, CFDictionaryRef options,
                       VTEncodeInfoFlags *flags) {
    Encoder *encoder = ENCODER(object);
    const OSType format = CVPixelBufferGetPixelFormatType(picture);
    if ((format != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange && format != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)
        || CVPixelBufferGetWidth(picture) != (size_t)encoder->size.width || CVPixelBufferGetHeight(picture) != (size_t)encoder->size.height) return kVTParameterErr;
    CMSampleBufferRef sample = NULL;
    uint32_t dropped = 0;
    OSStatus status = noErr;
    pthread_mutex_lock(&encoder->lock);
    @autoreleasepool {
        VideoChannel *channel = encoder->channel;
        if (!channel) status = kVTVideoEncoderMalfunctionErr;
        else if (!encoder->frames || channel->format != format) status = begin(encoder, format);
        if (!status) {
            CVPixelBufferLockBaseAddress(picture, kCVPixelBufferLock_ReadOnly);
            copyPicture((uint8_t *)channel + QM_VIDEO_INPUT, picture, encoder->size);
            CVPixelBufferUnlockBaseAddress(picture, kCVPixelBufferLock_ReadOnly);
            channel->time = time->value;
            channel->timescale = time->timescale;
            channel->duration = CMTIME_IS_NUMERIC(*duration) ? duration->value : 0;
            channel->durationTimescale = CMTIME_IS_NUMERIC(*duration) ? duration->timescale : 0;
            channel->key = options && CFDictionaryGetValue(options, kVTEncodeFrameOptionKey_ForceKeyFrame) == kCFBooleanTrue;
            status = request(encoder, QM_VIDEO_ENCODE);
        }
        if (!status && !(dropped = channel->dropped)) status = sampleOf(encoder, time, duration, &sample);
        if (!status) encoder->frames++;
        else os_log_error(logger(), "picture %{public}llu: %{public}d", encoder->frames, status);
    }
    pthread_mutex_unlock(&encoder->lock);
    if (flags) *flags = dropped ? kVTEncodeInfo_FrameDropped : 0;
    if (status) return status;
    VTEncoderSessionEmitEncodedFrame(encoder->session, frame, noErr, dropped ? kVTEncodeInfo_FrameDropped : 0, sample);
    if (sample) CFRelease(sample);
    return noErr;
}
// Every picture has been emitted when encode returns.
static OSStatus complete(Object object, const CMTime *until) {return noErr;}

// ---- the object ----
static OSStatus invalidate(Object object) {
    Encoder *encoder = ENCODER(object);
    pthread_mutex_lock(&encoder->lock);
    if (encoder->frames) {
        os_log(logger(), "%{public}s: %{public}llu pictures", getprogname(), encoder->frames);
        request(encoder, QM_VIDEO_END);
    }
    encoder->frames = 0;
    encoder->channel = NULL;
    if (encoder->connection) closeChannel(encoder->connection);
    encoder->connection = 0;
    pthread_mutex_unlock(&encoder->lock);
    return noErr;
}
static void finalize(Object object) {
    invalidate(object);
    Encoder *encoder = ENCODER(object);
    if (encoder->description) CFRelease(encoder->description);
    if (encoder->settings) CFRelease(encoder->settings);
    if (encoder->changed) CFRelease(encoder->changed);
    pthread_mutex_destroy(&encoder->lock);
}
static CFStringRef copyDescription(Object object) {
    return CFStringCreateWithFormat(NULL, NULL, CFSTR("<encoder of the Mac %p>"), object);
}
static const BaseClass kBase = {.version = 1, .storage = sizeof(Encoder), .invalidate = invalidate, .finalize = finalize, .copyDescription = copyDescription,
                                .copyProperty = copyProperty, .setProperty = setProperty};
static const EncoderClass kEncoder = {.version = 4, .start = start, .encode = encode, .complete = complete, .copySupported = copySupported};
static const Table kTable = {.base = &kBase, .encoder = &kEncoder};

static OSStatus create(CMVideoCodecType codec, CFAllocatorRef allocator, Object *made) {
    if (!made) return kVTParameterErr;
    io_connect_t connection = 0;
    VideoChannel *channel = openChannel(&connection);
    if (!channel || channel->magic != QM_VIDEO_MAGIC) {      // the next encoder of the system's list, then
        os_log(logger(), "%{public}s: no channel to the Mac", getprogname());
        if (channel) closeChannel(connection);
        return kVTCouldNotFindVideoEncoderErr;
    }
    Object object = NULL;
    const OSStatus status = CMDerivedObjectCreate(allocator, &kTable, VTVideoEncoderGetClassID(), &object);
    if (status) {closeChannel(connection); return status;}
    Encoder *encoder = ENCODER(object);
    memset(encoder, 0, sizeof *encoder);
    pthread_mutex_init(&encoder->lock, NULL);
    encoder->codec = codec;
    encoder->channel = channel;
    encoder->connection = connection;
    encoder->settings = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    encoder->changed = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    *made = object;
    return noErr;
}

__attribute__((visibility("default"))) void ExampleIPBEncoderRegister(void) {
    @autoreleasepool {
        for (int hevc = 0; hevc < 2; hevc++) {
            // The keys of VideoToolbox's own registry. By the rating this one comes before every other.
            NSDictionary *information = @{@"CMClassImplementationID": hevc ? @"tech.xvanturing.videoencoder.hevc" : @"tech.xvanturing.videoencoder.h264",
                                          @"VTIsHardwareAccelerated": @YES, @"VTRating": @1000, @"VTQualityRating": @1000};
            VTRegisterVideoEncoderWithInfo(hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264, (__bridge CFDictionaryRef)information, create);
        }
    }
}
