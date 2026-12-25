// SPDX-License-Identifier: BSD-2-Clause-Patent
// The Mac's side of the guest's video encoder: encodes the pictures that the guest's plug-in (VideoEncoder.m) puts into the memory window
// (VideoWire.h) with this Mac's own encoder.
//   qemu-video-host --window RUN_DIR/shared.bin
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../WindowHost.h"
#include "../Camera/CameraFeed.h"
#include "VideoWire.h"

static uint64_t nanoseconds(void) {return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);}

@interface Channel : NSObject
@end
@implementation Channel {
    VideoChannel *_channel;
    unsigned _number;
    VTCompressionSessionRef _session;
    CVPixelBufferPoolRef _pool;
    NSData *_sent;                   // the parameter sets that the guest has
    uint32_t _codec, _width, _height, _format;
    uint64_t _pictures, _bytes, _time;
}
- (instancetype)initWithChannel:(VideoChannel *)channel number:(unsigned)number {
    if ((self = [super init])) {
        _channel = channel;
        _number = number;
    }
    return self;
}
- (uint8_t *)at:(uint64_t)offset {return (uint8_t *)_channel + offset;}
- (void)end {
    if (_session) {
        if (_pictures) fprintf(stderr, "channel %u: %llu pictures, %.1f ms each, %.2f MB\n", _number, _pictures, (double)_time / 1e6 / (double)_pictures, (double)_bytes / 1e6);
        VTCompressionSessionInvalidate(_session);
        CFRelease(_session);
    }
    if (_pool) CVPixelBufferPoolRelease(_pool);
    _session = NULL;
    _pool = NULL;
    _sent = nil;
    _pictures = _bytes = _time = 0;
}
- (void)set:(NSData *)list {
    NSDictionary *settings = [NSPropertyListSerialization propertyListWithData:list options:0 format:NULL error:NULL];
    if (![settings isKindOfClass:[NSDictionary class]]) return;
    [settings enumerateKeysAndObjectsUsingBlock:^(NSString *key, id value, BOOL *stop) {
        // The guest takes the pictures as they come: none waits for a later one.
        if ([key isEqual:(id)kVTCompressionPropertyKey_AllowFrameReordering] || [key isEqual:(id)kVTCompressionPropertyKey_MaxFrameDelayCount]) return;
        const OSStatus status = VTSessionSetProperty(self->_session, (__bridge CFStringRef)key, (__bridge CFTypeRef)value);
        if (status) fprintf(stderr, "channel %u: %s refused (%d)\n", self->_number, key.UTF8String, (int)status);
    }];
}
- (OSStatus)start {
    [self end];
    _codec = _channel->codec; _width = _channel->width; _height = _channel->height; _format = _channel->format;
    if ((_codec != kCMVideoCodecType_H264 && _codec != kCMVideoCodecType_HEVC) || _width < 16 || _height < 16 || _width > 8192 || _height > 8192
        || qm_video_picture_bytes(_width, _height) > QM_VIDEO_INPUT_BYTES
        || (_format != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange && _format != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)) return kVTParameterErr;
    NSDictionary *pictures = @{(id)kCVPixelBufferPixelFormatTypeKey: @(_format), (id)kCVPixelBufferWidthKey: @(_width), (id)kCVPixelBufferHeightKey: @(_height),
                               (id)kCVPixelBufferIOSurfacePropertiesKey: @{}};
    OSStatus status = VTCompressionSessionCreate(NULL, (int32_t)_width, (int32_t)_height, _codec, NULL, (__bridge CFDictionaryRef)pictures, NULL, NULL, NULL, &_session);
    if (status) return status;
    VTSessionSetProperty(_session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    status = CVPixelBufferPoolCreate(NULL, NULL, (__bridge CFDictionaryRef)pictures, &_pool);
    const uint32_t code = CFSwapInt32HostToBig(_codec);
    fprintf(stderr, "channel %u: %.4s %u x %u\n", _number, (const char *)&code, _width, _height);
    return status;
}
- (OSStatus)take:(CMSampleBufferRef)sample {
    CMFormatDescriptionRef description = CMSampleBufferGetFormatDescription(sample);
    NSDictionary *atoms = (__bridge NSDictionary *)CMFormatDescriptionGetExtension(description, kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms);
    NSData *parameters = atoms[_codec == kCMVideoCodecType_HEVC ? @"hvcC" : @"avcC"];
    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    const size_t bytes = block ? CMBlockBufferGetDataLength(block) : 0;
    if (![parameters isKindOfClass:[NSData class]] || !bytes) return kVTVideoEncoderMalfunctionErr;
    const size_t before = [parameters isEqual:_sent] ? 0 : parameters.length;
    if (before + bytes > QM_VIDEO_OUTPUT_BYTES) return kVTVideoEncoderMalfunctionErr;
    if (before) memcpy([self at:QM_VIDEO_OUTPUT], parameters.bytes, before);
    const OSStatus status = CMBlockBufferCopyDataBytes(block, 0, bytes, [self at:QM_VIDEO_OUTPUT + before]);
    if (status) return status;
    if (before) _sent = [parameters copy];
    NSArray *all = (__bridge NSArray *)CMSampleBufferGetSampleAttachmentsArray(sample, false);
    NSDictionary *attachments = all.firstObject;
    _channel->parameters = (uint32_t)before;
    _channel->bytes = (uint32_t)bytes;
    _channel->isKey = ![attachments[(id)kCMSampleAttachmentKey_NotSync] boolValue];
    NSNumber *needed = attachments[(id)kCMSampleAttachmentKey_IsDependedOnByOthers];
    _channel->disposable = needed && !needed.boolValue;
    _bytes += bytes;
    return noErr;
}
- (OSStatus)encode {
    if (!_session || _channel->format != _format) return kVTInvalidSessionErr;
    const uint64_t began = nanoseconds();
    CVPixelBufferRef picture = NULL;
    OSStatus status = CVPixelBufferPoolCreatePixelBuffer(NULL, _pool, &picture);
    if (status) return status;
    CVPixelBufferLockBaseAddress(picture, 0);
    const uint8_t *from = [self at:QM_VIDEO_INPUT];
    for (size_t plane = 0; plane < 2; plane++) {
        uint8_t *to = CVPixelBufferGetBaseAddressOfPlane(picture, plane);
        const size_t row = CVPixelBufferGetBytesPerRowOfPlane(picture, plane), width = plane ? (_width + 1) / 2 * 2 : _width, rows = plane ? (_height + 1) / 2 : _height;
        for (size_t y = 0; y < rows; y++, from += width) memcpy(to + y * row, from, width);
    }
    CVPixelBufferUnlockBaseAddress(picture, 0);
    const CMTime duration = _channel->durationTimescale ? CMTimeMake(_channel->duration, _channel->durationTimescale) : kCMTimeInvalid;
    __block CMSampleBufferRef made = NULL;
    __block OSStatus result = noErr;
    __block BOOL dropped = NO;
    status = VTCompressionSessionEncodeFrameWithOutputHandler(_session, picture, CMTimeMake(_channel->time, _channel->timescale), duration,
        _channel->key ? (__bridge CFDictionaryRef)@{(id)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES} : NULL, NULL,
        ^(OSStatus code, VTEncodeInfoFlags flags, CMSampleBufferRef sample) {
            result = code;
            dropped = (flags & kVTEncodeInfo_FrameDropped) != 0;
            if (sample) made = (CMSampleBufferRef)CFRetain(sample);
        });
    CVPixelBufferRelease(picture);
    if (!status) status = VTCompressionSessionCompleteFrames(_session, kCMTimeInvalid);
    if (!status) status = result;
    _channel->dropped = !status && (dropped || !made);
    if (!status && !_channel->dropped) status = [self take:made];
    if (made) CFRelease(made);
    _pictures++;
    _time += nanoseconds() - began;
    return status;
}
- (void)serve {
    pthread_setname_np([NSString stringWithFormat:@"channel %u", _number].UTF8String);
    _channel->answered = _channel->request;
    _channel->magic = QM_VIDEO_MAGIC;
    for (uint64_t last = 0;;) @autoreleasepool {
        const uint64_t number = _channel->request, now = nanoseconds();
        if (number == _channel->answered) {
            // An application that ended in the middle of a film sends no END.
            if (_session && now - last > 60 * NSEC_PER_SEC) [self end];
            usleep(now - last < NSEC_PER_SEC ? 200 : 4000);
            continue;
        }
        atomic_thread_fence(memory_order_seq_cst);
        last = now;
        OSStatus status = noErr;
        const uint32_t operation = _channel->operation, settings = _channel->settings;
        _channel->parameters = _channel->bytes = _channel->dropped = _channel->isKey = _channel->disposable = 0;
        if (operation == QM_VIDEO_START) status = [self start];
        if (!status && _session && operation != QM_VIDEO_END && settings && settings <= QM_VIDEO_SETTINGS_BYTES)
            [self set:[NSData dataWithBytes:[self at:QM_VIDEO_SETTINGS] length:settings]];
        if (operation == QM_VIDEO_ENCODE) status = [self encode];
        else if (operation == QM_VIDEO_END) [self end];
        if (status) fprintf(stderr, "channel %u: request %u failed (%d)\n", _number, operation, (int)status);
        _channel->status = status;
        atomic_thread_fence(memory_order_seq_cst);
        _channel->answered = number;
    }
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        struct stat status;
        const int file = argc == 3 && !strcmp(argv[1], "--window") ? open(argv[2], O_RDWR) : -1;
        if (file < 0 || fstat(file, &status) || (uint64_t)status.st_size < 2 * (QM_CAMERA_BYTES + QM_VIDEO_BYTES)) {
            fprintf(stderr, "usage: qemu-video-host --window SHARED.BIN\n");
            return 2;
        }
        setvbuf(stderr, NULL, _IOLBF, 0);
        uint8_t *window = mmap(NULL, QM_VIDEO_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, file, (off_t)(qm_camera((uint64_t)status.st_size) - QM_VIDEO_BYTES));
        if (window == MAP_FAILED) {perror("mmap"); return 1;}
        if (!window_wait(file)) return 1;
        for (unsigned i = 0; i < QM_VIDEO_CHANNELS; i++) {
            Channel *channel = [[Channel alloc] initWithChannel:(VideoChannel *)(window + i * QM_VIDEO_CHANNEL_BYTES) number:i];
            NSThread *thread = [[NSThread alloc] initWithTarget:channel selector:@selector(serve) object:nil];
            thread.qualityOfService = NSQualityOfServiceUserInitiated;
            [thread start];
        }
        for (;;) pause();
    }
}
