// SPDX-License-Identifier: BSD-2-Clause-Patent
// The Mac's side of the guest's cameras (run-qemu.py --camera, or scripts/qemu-camera.py for a guest that runs): pictures of a file or of this Mac's camera into the memory window, where
// the camera service in the guest reads them (CameraFeed.h).
//   qemu-camera-host --window RUN_DIR/shared.bin --back SOURCE [--front SOURCE]
// A SOURCE is the path of a picture, the path of a film, which repeats, or "mac" for this Mac's camera (macOS asks for permission, for the
// program that started this one). A source only runs while a program in the guest uses that camera.
#import <AVFoundation/AVFoundation.h>
#import <CoreImage/CoreImage.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "../WindowHost.h"
#include "CameraFeed.h"

@interface Source : NSObject
@property(nonatomic) CameraFeed *feed;
@property(nonatomic) NSString *name;
- (BOOL)prepare;
- (void)begin;
- (void)end;
@end
@implementation Source {
    VTPixelTransferSessionRef _transfer;
    CVPixelBufferRef _scaled;
}
- (BOOL)prepare {
    VTPixelTransferSessionCreate(NULL, &_transfer);
    if (!_transfer) return NO;
    VTSessionSetProperty(_transfer, kVTPixelTransferPropertyKey_ScalingMode, kVTScalingMode_Trim);
    VTSessionSetProperty(_transfer, kVTPixelTransferPropertyKey_DestinationYCbCrMatrix, kCVImageBufferYCbCrMatrix_ITU_R_709_2);
    CVPixelBufferCreate(NULL, CAMERA_FEED_WIDTH, CAMERA_FEED_HEIGHT, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
                        (__bridge CFDictionaryRef)@{(id)kCVPixelBufferIOSurfacePropertiesKey: @{}}, &_scaled);
    return _scaled != NULL;
}
- (void)begin {}
- (void)end {}
- (void)write:(CVPixelBufferRef)picture {
    CameraFeed *feed = self.feed;
    const uint64_t newest = feed->newest;
    const unsigned place = (unsigned)(newest % CAMERA_FEED_PICTURES);
    if (feed->held == place + 1 || VTPixelTransferSessionTransferImage(_transfer, picture, _scaled)) return;
    uint8_t *to = (uint8_t *)feed + camera_feed_picture(feed, place);
    CVPixelBufferLockBaseAddress(_scaled, kCVPixelBufferLock_ReadOnly);
    for (size_t plane = 0; plane < 2; plane++) {
        const uint8_t *from = CVPixelBufferGetBaseAddressOfPlane(_scaled, plane);
        const size_t row = CVPixelBufferGetBytesPerRowOfPlane(_scaled, plane), rows = feed->height >> plane;
        for (size_t y = 0; y < rows; y++, to += feed->width) memcpy(to, from + y * row, feed->width);
    }
    CVPixelBufferUnlockBaseAddress(_scaled, kCVPixelBufferLock_ReadOnly);
    atomic_thread_fence(memory_order_seq_cst);
    feed->newest = newest + 1;
}
@end

@interface PictureSource : Source
@end
@implementation PictureSource {
    CVPixelBufferRef _picture;
}
- (BOOL)prepare {
    CIImage *image = [CIImage imageWithContentsOfURL:[NSURL fileURLWithPath:self.name] options:@{kCIImageApplyOrientationProperty: @YES}];
    if (!image || ![super prepare]) return NO;
    image = [image imageByApplyingTransform:CGAffineTransformMakeTranslation(-image.extent.origin.x, -image.extent.origin.y)];
    // The whole picture on grey: nothing of a page or a code is cut off.
    const CGFloat scale = MIN(CAMERA_FEED_WIDTH / image.extent.size.width, CAMERA_FEED_HEIGHT / image.extent.size.height);
    image = [image imageByApplyingTransform:CGAffineTransformMakeScale(scale, scale) highQualityDownsample:YES];
    image = [image imageByApplyingTransform:CGAffineTransformMakeTranslation((CAMERA_FEED_WIDTH - image.extent.size.width) / 2, (CAMERA_FEED_HEIGHT - image.extent.size.height) / 2)];
    image = [image imageByCompositingOverImage:[CIImage imageWithColor:[CIColor colorWithRed:0.5 green:0.5 blue:0.5]]];
    CVPixelBufferCreate(NULL, CAMERA_FEED_WIDTH, CAMERA_FEED_HEIGHT, kCVPixelFormatType_32BGRA,
                        (__bridge CFDictionaryRef)@{(id)kCVPixelBufferIOSurfacePropertiesKey: @{}}, &_picture);
    if (!_picture) return NO;
    [[CIContext context] render:image toCVPixelBuffer:_picture bounds:CGRectMake(0, 0, CAMERA_FEED_WIDTH, CAMERA_FEED_HEIGHT)
                     colorSpace:CGColorSpaceCreateWithName(kCGColorSpaceSRGB)];
    return YES;
}
- (void)begin {[self write:_picture];}
@end

@interface FilmSource : Source
@end
@implementation FilmSource {
    AVAsset *_film;
    dispatch_queue_t _queue;
    atomic_bool _running;
}
- (BOOL)prepare {
    _film = [AVURLAsset URLAssetWithURL:[NSURL fileURLWithPath:self.name] options:nil];
    _queue = dispatch_queue_create("tech.xvanturing.camera.film", DISPATCH_QUEUE_SERIAL);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return [_film tracksWithMediaType:AVMediaTypeVideo].count && [super prepare];
}
- (void)begin {
    atomic_store(&_running, true);
    dispatch_async(_queue, ^{while (atomic_load(&self->_running)) @autoreleasepool {if (![self once]) return;}});
}
- (void)end {atomic_store(&_running, false);}
- (BOOL)once {
    // The composition turns a film as its metadata says, as a player does.
    AVAssetReader *reader = [AVAssetReader assetReaderWithAsset:_film error:nil];
    AVAssetReaderVideoCompositionOutput *output = [AVAssetReaderVideoCompositionOutput
        assetReaderVideoCompositionOutputWithVideoTracks:[_film tracksWithMediaType:AVMediaTypeVideo]
                                           videoSettings:@{(id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)}];
    output.videoComposition = [AVVideoComposition videoCompositionWithPropertiesOfAsset:_film];
#pragma clang diagnostic pop
    if (![reader canAddOutput:output]) return NO;
    [reader addOutput:output];
    if (![reader startReading]) return NO;
    const CFTimeInterval start = CACurrentMediaTime();
    unsigned pictures = 0;
    for (CMSampleBufferRef sample; atomic_load(&_running) && (sample = [output copyNextSampleBuffer]); CFRelease(sample)) {
        const double wait = CMTimeGetSeconds(CMSampleBufferGetPresentationTimeStamp(sample)) - (CACurrentMediaTime() - start);
        if (wait > 0) usleep((useconds_t)(MIN(wait, 1) * 1e6));
        CVPixelBufferRef picture = CMSampleBufferGetImageBuffer(sample);
        if (picture) {[self write:picture]; pictures++;}
    }
    [reader cancelReading];
    return pictures > 0;
}
@end

@interface MacSource : Source <AVCaptureVideoDataOutputSampleBufferDelegate>
@end
@implementation MacSource {
    AVCaptureSession *_session;
}
- (BOOL)prepare {
    AVCaptureDevice *device = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    if (!device) {fprintf(stderr, "qemu-camera-host: this Mac has no camera\n"); return NO;}
    return [super prepare];
}
- (void)begin {
    [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
        if (!granted) {fprintf(stderr, "qemu-camera-host: macOS does not allow the use of the camera (System Settings, Privacy & Security, Camera)\n"); return;}
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.feed->wanted) return;
            if (!self->_session) {
                NSError *error = nil;
                AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:[AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo] error:&error];
                AVCaptureVideoDataOutput *output = [AVCaptureVideoDataOutput new];
                self->_session = [AVCaptureSession new];
                if (!input || ![self->_session canAddInput:input] || ![self->_session canAddOutput:output]) {
                    fprintf(stderr, "qemu-camera-host: %s\n", error.localizedDescription.UTF8String ?: "the camera cannot be used");
                    return;
                }
                [self->_session addInput:input];
                [self->_session addOutput:output];
                [output setSampleBufferDelegate:self queue:dispatch_queue_create("tech.xvanturing.camera.mac", DISPATCH_QUEUE_SERIAL)];
            }
            [self->_session startRunning];
        });
    }];
}
- (void)end {[_session stopRunning];}
- (void)captureOutput:(AVCaptureOutput *)output didOutputSampleBuffer:(CMSampleBufferRef)sample fromConnection:(AVCaptureConnection *)connection {
    CVPixelBufferRef picture = CMSampleBufferGetImageBuffer(sample);
    if (picture) [self write:picture];
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *path = NULL, *names[CAMERA_FEEDS] = {NULL};
        for (int i = 1; i + 1 < argc; i += 2) {
            if (!strcmp(argv[i], "--window")) path = argv[i + 1];
            else if (!strcmp(argv[i], "--back")) names[0] = argv[i + 1];
            else if (!strcmp(argv[i], "--front")) names[1] = argv[i + 1];
        }
        struct stat status;
        const int file = path ? open(path, O_RDWR) : -1;
        if (file < 0 || fstat(file, &status) || (uint64_t)status.st_size < 2 * QM_CAMERA_BYTES || camera_feed_offset(CAMERA_FEEDS) > QM_CAMERA_BYTES) {
            fprintf(stderr, "usage: qemu-camera-host --window SHARED.BIN --back SOURCE [--front SOURCE]\n");
            return 2;
        }
        uint8_t *window = mmap(NULL, QM_CAMERA_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, file, (off_t)qm_camera((uint64_t)status.st_size));
        if (window == MAP_FAILED) {perror("mmap"); return 1;}
        if (!window_wait(file)) return 1;
        static NSMutableArray<Source *> *sources;
        sources = [NSMutableArray array];
        for (unsigned i = 0; i < CAMERA_FEEDS; i++) {
            if (!names[i]) continue;
            NSString *name = @(names[i]);
            Source *source = nil;
            if ([name isEqual:@"mac"]) source = [MacSource new];
            else if ([CIImage imageWithContentsOfURL:[NSURL fileURLWithPath:name]]) source = [PictureSource new];
            else source = [FilmSource new];
            source.name = name;
            source.feed = (CameraFeed *)(window + camera_feed_offset(i));
            if (![source prepare]) {fprintf(stderr, "qemu-camera-host: %s is neither a picture nor a film nor \"mac\"\n", names[i]); return 1;}
            source.feed->width = CAMERA_FEED_WIDTH;
            source.feed->height = CAMERA_FEED_HEIGHT;
            atomic_thread_fence(memory_order_seq_cst);
            source.feed->magic = CAMERA_FEED_MAGIC;
            [sources addObject:source];
        }
        static uint32_t running[CAMERA_FEEDS];
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC, 10 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer, ^{
            for (NSUInteger i = 0; i < sources.count; i++) {
                const uint32_t wanted = sources[i].feed->wanted;
                if (wanted == running[i]) continue;
                running[i] = wanted;
                fprintf(stderr, "%s %s\n", wanted ? "starts" : "stops after", wanted ? sources[i].name.UTF8String
                        : [NSString stringWithFormat:@"%llu pictures, %llu taken", sources[i].feed->newest, sources[i].feed->taken].UTF8String);
                if (wanted) [sources[i] begin];
                else [sources[i] end];
            }
        });
        dispatch_resume(timer);
        // Without a source the guest shows its own test picture again.
        static NSMutableArray *signals;
        signals = [NSMutableArray array];
        for (NSNumber *number in @[@(SIGINT), @(SIGTERM)]) {
            signal(number.intValue, SIG_IGN);
            dispatch_source_t ending = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)number.intValue, 0, dispatch_get_main_queue());
            dispatch_source_set_event_handler(ending, ^{
                for (Source *source in sources) source.feed->magic = 0;
                exit(0);
            });
            dispatch_resume(ending);
            [signals addObject:ending];
        }
        CFRunLoopRun();
    }
    return 0;
}
