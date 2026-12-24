// SPDX-License-Identifier: BSD-2-Clause-Patent
// Tests the guest's cameras (package/Camera) with AVFoundation as any application would: lists what the system offers, shows the chosen
// camera, counts its pictures, and takes a photo. Everything also goes to the unified log, subsystem tech.xvanturing.cameratest.
#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>
#include <os/log.h>

static os_log_t gLog;
static NSString *L(NSString *key) {return NSLocalizedString(key, nil);}

@interface PreviewView : UIView
@property(nonatomic, readonly) AVCaptureVideoPreviewLayer *preview;
@end
@implementation PreviewView
+ (Class)layerClass {return [AVCaptureVideoPreviewLayer class];}
- (AVCaptureVideoPreviewLayer *)preview {return (AVCaptureVideoPreviewLayer *)self.layer;}
@end

@interface ViewController : UIViewController <AVCaptureVideoDataOutputSampleBufferDelegate, AVCapturePhotoCaptureDelegate>
@end
@implementation ViewController {
    AVCaptureSession *_session;
    AVCaptureVideoDataOutput *_output;
    AVCapturePhotoOutput *_photo;
    NSArray<AVCaptureDevice *> *_devices;
    NSUInteger _index;
    dispatch_queue_t _queue;
    PreviewView *_preview;
    UILabel *_status;
    UIImageView *_picture;
    uint64_t _frames;
    CFTimeInterval _since;
    AVCaptureDeviceRotationCoordinator *_rotation;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    _queue = dispatch_queue_create("tech.xvanturing.cameratest.session", DISPATCH_QUEUE_SERIAL);
    _session = [AVCaptureSession new];
    _preview = [[PreviewView alloc] initWithFrame:self.view.bounds];
    _preview.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _preview.preview.session = _session;
    _preview.preview.videoGravity = AVLayerVideoGravityResizeAspect;
    [self.view addSubview:_preview];
    _status = [UILabel new];
    _status.numberOfLines = 0;
    _status.textColor = UIColor.whiteColor;
    _status.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
    _status.font = [UIFont monospacedDigitSystemFontOfSize:17 weight:UIFontWeightRegular];
    _picture = [UIImageView new];
    _picture.contentMode = UIViewContentModeScaleAspectFit;
    UIButton *next = [UIButton buttonWithConfiguration:UIButtonConfiguration.tintedButtonConfiguration
                                         primaryAction:[UIAction actionWithTitle:L(@"Next camera") image:nil identifier:nil handler:^(UIAction *action) {[self next];}]];
    UIButton *photo = [UIButton buttonWithConfiguration:UIButtonConfiguration.filledButtonConfiguration
                                          primaryAction:[UIAction actionWithTitle:L(@"Take photo") image:nil identifier:nil handler:^(UIAction *action) {[self take];}]];
    for (UIView *view in @[_status, next, photo, _picture]) {
        view.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:view];
    }
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_status.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12], [_status.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20],
        [next.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-24], [next.trailingAnchor constraintEqualToAnchor:safe.centerXAnchor constant:-12],
        [photo.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-24], [photo.leadingAnchor constraintEqualToAnchor:safe.centerXAnchor constant:12],
        [_picture.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12], [_picture.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20],
        [_picture.widthAnchor constraintEqualToConstant:320], [_picture.heightAnchor constraintEqualToConstant:240]]];
    [self say:L(@"Waiting for permission to use the camera")];
    [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
        os_log(gLog, "access %{public}d", granted);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (granted) [self find];
            else [self say:L(@"No permission to use the camera")];
        });
    }];
}
// The preview upright however the iPad is held: the coordinator says by how much to turn it.
- (void)observeValueForKeyPath:(NSString *)path ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
    dispatch_async(dispatch_get_main_queue(), ^{
        const CGFloat angle = self->_rotation.videoRotationAngleForHorizonLevelPreview;
        AVCaptureConnection *connection = self->_preview.preview.connection;
        if ([connection isVideoRotationAngleSupported:angle]) connection.videoRotationAngle = angle;
        os_log(gLog, "preview turned by %{public}.0f degrees", connection.videoRotationAngle);
    });
}
- (void)follow:(AVCaptureDevice *)device {
    static NSString *const key = @"videoRotationAngleForHorizonLevelPreview";
    [_rotation removeObserver:self forKeyPath:key];
    _rotation = [[AVCaptureDeviceRotationCoordinator alloc] initWithDevice:device previewLayer:_preview.preview];
    [_rotation addObserver:self forKeyPath:key options:NSKeyValueObservingOptionInitial context:NULL];
}
- (void)say:(NSString *)text {
    _status.text = text;
    os_log(gLog, "status: %{public}@", text);
}
- (void)find {
    NSArray *types = @[AVCaptureDeviceTypeBuiltInWideAngleCamera, AVCaptureDeviceTypeExternal, AVCaptureDeviceTypeContinuityCamera];
    AVCaptureDeviceDiscoverySession *found = [AVCaptureDeviceDiscoverySession discoverySessionWithDeviceTypes:types mediaType:AVMediaTypeVideo
                                                                                                    position:AVCaptureDevicePositionUnspecified];
    _devices = found.devices;
    for (AVCaptureDevice *device in _devices)
        os_log(gLog, "device %{public}@ %{public}@ position %{public}ld model %{public}@ formats %{public}@", device.uniqueID, device.deviceType, (long)device.position, device.modelID, device.formats);
    if (!_devices.count) {[self say:L(@"The system offers no camera")]; return;}
    _index = 0;
    [self use];
}
- (void)next {
    if (_devices.count) {_index = (_index + 1) % _devices.count; [self use];}
}
- (void)use {
    AVCaptureDevice *device = _devices[_index];
    dispatch_async(_queue, ^{
        NSError *error = nil;
        [self->_session beginConfiguration];
        for (AVCaptureInput *input in self->_session.inputs) [self->_session removeInput:input];
        AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:device error:&error];
        const BOOL taken = input && [self->_session canAddInput:input];
        if (taken) [self->_session addInput:input];
        if (!self->_output) {
            self->_output = [AVCaptureVideoDataOutput new];
            self->_photo = [AVCapturePhotoOutput new];
            [self->_output setSampleBufferDelegate:self queue:self->_queue];
            if ([self->_session canAddOutput:self->_output]) [self->_session addOutput:self->_output];
            if ([self->_session canAddOutput:self->_photo]) [self->_session addOutput:self->_photo];
        }
        [self->_session commitConfiguration];
        self->_frames = 0;
        self->_since = CACurrentMediaTime();
        if (!self->_session.running) [self->_session startRunning];
        os_log(gLog, "using %{public}@: input %{public}d running %{public}d error %{public}@", device.localizedName, taken, self->_session.running, error);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) [self say:error.localizedDescription];
            [self follow:device];
        });
    });
}
- (void)captureOutput:(AVCaptureOutput *)output didOutputSampleBuffer:(CMSampleBufferRef)sample fromConnection:(AVCaptureConnection *)connection {
    if (++_frames % 30) return;
    const double rate = _frames / (CACurrentMediaTime() - _since);
    CVImageBufferRef image = CMSampleBufferGetImageBuffer(sample);
    const size_t width = CVPixelBufferGetWidth(image), height = CVPixelBufferGetHeight(image);
    const uint64_t frames = _frames;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self say:[NSString stringWithFormat:L(@"%@: %zu × %zu, %.1f pictures a second, %llu in all"), self->_devices[self->_index].localizedName, width, height, rate, frames]];
    });
}
- (void)take {
    dispatch_async(_queue, ^{
        if (self->_photo.connections.count) [self->_photo capturePhotoWithSettings:[AVCapturePhotoSettings photoSettings] delegate:self];
    });
}
- (void)captureOutput:(AVCapturePhotoOutput *)output didFinishProcessingPhoto:(AVCapturePhoto *)photo error:(NSError *)error {
    NSData *data = error ? nil : photo.fileDataRepresentation;
    const CMVideoDimensions size = photo.resolvedSettings.photoDimensions;
    os_log(gLog, "photo %{public}d x %{public}d, %{public}lu bytes, error %{public}@", size.width, size.height, (unsigned long)data.length, error);
    UIImage *image = data ? [UIImage imageWithData:data] : nil;
    dispatch_async(dispatch_get_main_queue(), ^{self->_picture.image = image;});
}
- (BOOL)prefersStatusBarHidden {return YES;}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic) UIWindow *window;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    gLog = os_log_create("tech.xvanturing.cameratest", "camera");
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [ViewController new];
    [self.window makeKeyAndVisible];
    application.idleTimerDisabled = YES;
    return YES;
}
@end
int main(int argc, char **argv) {
    @autoreleasepool {return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));}
}
