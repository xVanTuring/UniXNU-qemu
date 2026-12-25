// SPDX-License-Identifier: BSD-2-Clause-Patent
// Tries the guest's encoder plug-in (VideoEncoder.m) on the Mac, whose VideoToolbox has the same interface for encoders, together with
// qemu-video-host: moving pictures go in through a VTCompressionSession of the plug-in, and what comes out is decoded and compared.
//   qemu-video-check WINDOW_FILE    (a file of the window's size, which qemu-video-host serves)
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "../Camera/CameraFeed.h"
#include "VideoWire.h"

void ExampleIPBEncoderRegister(void);
static VideoChannel *gChannel;
VideoChannel *videoCheckChannel(void) {return gChannel;}

static CVPixelBufferRef scene(int width, int height, int number, OSType format) CF_RETURNS_RETAINED;
static CVPixelBufferRef scene(int width, int height, int number, OSType format) {
    CVPixelBufferRef picture = NULL;
    CVPixelBufferCreate(NULL, (size_t)width, (size_t)height, format, (__bridge CFDictionaryRef)@{(id)kCVPixelBufferIOSurfacePropertiesKey: @{}}, &picture);
    CVPixelBufferLockBaseAddress(picture, 0);
    for (size_t plane = 0; plane < 2; plane++) {
        uint8_t *at = CVPixelBufferGetBaseAddressOfPlane(picture, plane);
        const size_t row = CVPixelBufferGetBytesPerRowOfPlane(picture, plane);
        for (int y = 0; y < (plane ? height / 2 : height); y++) for (int x = 0; x < width; x++) {
            if (!plane) {
                const int box = x > 40 + number * 8 && x < 200 + number * 8 && y > 100 && y < 260;
                at[(size_t)y * row + (size_t)x] = (uint8_t)(box ? 220 : 40 + (x + y + number * 2) % 256 / 2);
            } else at[(size_t)y * row + (size_t)x] = (uint8_t)(x & 1 ? 100 + number : 150 - y * 40 / height);
        }
    }
    CVPixelBufferUnlockBaseAddress(picture, 0);
    return picture;
}
// Mean difference of the two pictures' luma and chroma.
static double difference(CVPixelBufferRef a, CVPixelBufferRef b) {
    double sum = 0, count = 0;
    CVPixelBufferLockBaseAddress(a, kCVPixelBufferLock_ReadOnly);
    CVPixelBufferLockBaseAddress(b, kCVPixelBufferLock_ReadOnly);
    for (size_t plane = 0; plane < 2; plane++) {
        const size_t rows = CVPixelBufferGetHeightOfPlane(a, plane), width = CVPixelBufferGetWidthOfPlane(a, plane) * (plane ? 2 : 1);
        const uint8_t *p = CVPixelBufferGetBaseAddressOfPlane(a, plane), *q = CVPixelBufferGetBaseAddressOfPlane(b, plane);
        for (size_t y = 0; y < rows; y++, p += CVPixelBufferGetBytesPerRowOfPlane(a, plane), q += CVPixelBufferGetBytesPerRowOfPlane(b, plane))
            for (size_t x = 0; x < width; x++) sum += abs(p[x] - q[x]);
        count += (double)rows * (double)width;
    }
    CVPixelBufferUnlockBaseAddress(a, kCVPixelBufferLock_ReadOnly);
    CVPixelBufferUnlockBaseAddress(b, kCVPixelBufferLock_ReadOnly);
    return sum / count;
}

static BOOL try(CMVideoCodecType codec, int width, int height, OSType format, NSDictionary *settings) {
    const int kPictures = 45;
    const uint32_t name = CFSwapInt32HostToBig(codec);
    NSString *identifier = codec == kCMVideoCodecType_HEVC ? @"tech.xvanturing.videoencoder.hevc" : @"tech.xvanturing.videoencoder.h264";
    VTCompressionSessionRef session = NULL;
    OSStatus status = VTCompressionSessionCreate(NULL, width, height, codec, (__bridge CFDictionaryRef)@{(id)kVTVideoEncoderSpecification_EncoderID: identifier},
                                                 NULL, NULL, NULL, NULL, &session);
    if (status) {printf("FAIL %.4s: no session (%d)\n", (const char *)&name, (int)status); return NO;}
    CFStringRef used = NULL;
    VTSessionCopyProperty(session, kVTCompressionPropertyKey_EncoderID, NULL, &used);
    for (NSString *key in settings) {
        status = VTSessionSetProperty(session, (__bridge CFStringRef)key, (__bridge CFTypeRef)settings[key]);
        if (status) {printf("FAIL %.4s: %s (%d)\n", (const char *)&name, key.UTF8String, (int)status); return NO;}
    }
    NSMutableArray *samples = [NSMutableArray array];
    __block OSStatus failed = noErr;
    const uint64_t began = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    for (int i = 0; i < kPictures; i++) {
        CVPixelBufferRef picture = scene(width, height, i, format);
        status = VTCompressionSessionEncodeFrameWithOutputHandler(session, picture, CMTimeMake(i * 20, 600), CMTimeMake(20, 600),
            i == 20 ? (__bridge CFDictionaryRef)@{(id)kVTEncodeFrameOptionKey_ForceKeyFrame: @YES} : NULL, NULL,
            ^(OSStatus code, VTEncodeInfoFlags flags, CMSampleBufferRef sample) {
                if (code) failed = code;
                if (sample) @synchronized(samples) {[samples addObject:(__bridge id)sample];}
            });
        CVPixelBufferRelease(picture);
        if (status) failed = status;
    }
    VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
    const double each = (double)(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - began) / 1e6 / kPictures;
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
    size_t bytes = 0;
    unsigned keys = 0, decoded = 0;
    BOOL forced = NO, times = YES;
    double worst = 0;
    VTDecompressionSessionRef decoder = NULL;
    for (NSUInteger i = 0; i < samples.count; i++) {
        CMSampleBufferRef sample = (__bridge CMSampleBufferRef)samples[i];
        bytes += CMSampleBufferGetTotalSampleSize(sample);
        NSDictionary *attachments = ((__bridge NSArray *)CMSampleBufferGetSampleAttachmentsArray(sample, false)).firstObject;
        const BOOL key = ![attachments[(id)kCMSampleAttachmentKey_NotSync] boolValue];
        keys += key;
        if (i == 20) forced = key;
        if (CMTimeCompare(CMSampleBufferGetPresentationTimeStamp(sample), CMTimeMake((int64_t)i * 20, 600))) times = NO;
        if (!decoder && VTDecompressionSessionCreate(NULL, CMSampleBufferGetFormatDescription(sample), NULL,
                                                     (__bridge CFDictionaryRef)@{(id)kCVPixelBufferPixelFormatTypeKey: @(format)}, NULL, &decoder)) break;
        __block CVPixelBufferRef got = NULL;
        VTDecompressionSessionDecodeFrameWithOutputHandler(decoder, sample, 0, NULL, ^(OSStatus code, VTDecodeInfoFlags flags, CVImageBufferRef picture, CMTime time, CMTime duration) {
            if (!code && picture) got = CVPixelBufferRetain(picture);
        });
        VTDecompressionSessionWaitForAsynchronousFrames(decoder);
        if (!got) continue;
        CVPixelBufferRef original = scene(width, height, (int)i, format);
        worst = MAX(worst, difference(original, got));
        CVPixelBufferRelease(original);
        CVPixelBufferRelease(got);
        decoded++;
    }
    if (decoder) CFRelease(decoder);
    const BOOL good = !failed && samples.count == (NSUInteger)kPictures && decoded == (unsigned)kPictures && forced && times && worst < 6;
    printf("%s %.4s %dx%d by %s: %lu of %d pictures (%d), %u decoded, %u stand alone, %zu bytes, %.1f ms each, largest mean difference %.2f\n", good ? "PASS" : "FAIL",
           (const char *)&name, width, height, used ? ((__bridge NSString *)used).UTF8String : "?", (unsigned long)samples.count, kPictures, (int)failed, decoded, keys, bytes, each, worst);
    return good;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        struct stat status;
        const int file = argc == 2 ? open(argv[1], O_RDWR) : -1;
        if (file < 0 || fstat(file, &status)) return 2;
        gChannel = mmap(NULL, QM_VIDEO_CHANNEL_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, file, (off_t)(qm_camera((uint64_t)status.st_size) - QM_VIDEO_BYTES));
        if (gChannel == MAP_FAILED) return 1;
        CFArrayRef list = NULL;
        VTCopyVideoEncoderList(NULL, &list);       // the system's own encoders first, as in the guest
        if (list) CFRelease(list);
        ExampleIPBEncoderRegister();
        const OSType video = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, full = kCVPixelFormatType_420YpCbCr8BiPlanarFullRange;
        BOOL good = try(kCMVideoCodecType_H264, 1920, 1080, video, @{(id)kVTCompressionPropertyKey_ProfileLevel: (id)kVTProfileLevel_H264_High_AutoLevel,
            (id)kVTCompressionPropertyKey_AverageBitRate: @8000000, (id)kVTCompressionPropertyKey_RealTime: @YES, (id)kVTCompressionPropertyKey_ExpectedFrameRate: @30,
            (id)kVTCompressionPropertyKey_ColorPrimaries: (id)kCVImageBufferColorPrimaries_ITU_R_709_2});
        good &= try(kCMVideoCodecType_H264, 1280, 720, full, @{});
        good &= try(kCMVideoCodecType_HEVC, 1920, 1080, video, @{(id)kVTCompressionPropertyKey_ProfileLevel: (id)kVTProfileLevel_HEVC_Main_AutoLevel});
        good &= try(kCMVideoCodecType_H264, 2732, 2048, video, @{});
        printf("%s\n", good ? "PASS" : "FAIL");
        return !good;
    }
}
