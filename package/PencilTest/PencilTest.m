// SPDX-License-Identifier: BSD-2-Clause-Patent
// An application for the guest that shows what UIKit gives an application of a touch: its type, force, altitude, azimuth and rate. It draws
// pencil strokes as wide as their force and as pale as their tilt, finger strokes in blue. Each touch goes into the system's log as well
// (subsystem tech.xvanturing.penciltest), which scripts/guest-agent.py log --match PencilTest prints: a script can compare what
// scripts/qemu-pencil.py sent with what arrived here.
//
// build-qemu-metal.py puts it into the Data volume (ngpu/applications, shown in /Applications by zzyd-native-applications-union.patch).
#import <UIKit/UIKit.h>
#import <os/log.h>

static NSString *L(NSString *key) {return NSLocalizedString(key, nil);}
static os_log_t gLog;
static double degrees(double radians) {return radians * 180 / M_PI;}

@interface Canvas : UIView
@property(nonatomic, strong) UILabel *readout;
- (void)clear;
@end

@implementation Canvas {
    CGContextRef _ink;
    CGFloat _scale;
    CGPoint _last;
    NSTimeInterval _began;
    NSUInteger _samples, _coalesced;
    CGFloat _minimumForce, _maximumForce;
}
- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = UIColor.whiteColor;
        self.multipleTouchEnabled = YES;
        self.contentMode = UIViewContentModeRedraw;
    }
    return self;
}
- (void)layoutSubviews {
    [super layoutSubviews];
    const CGFloat scale = self.window.screen.scale ?: 2;
    const size_t width = (size_t)(self.bounds.size.width * scale), height = (size_t)(self.bounds.size.height * scale);
    if (!width || !height || (_ink && CGBitmapContextGetWidth(_ink) == width && CGBitmapContextGetHeight(_ink) == height)) return;
    if (_ink) CGContextRelease(_ink);
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    _ink = CGBitmapContextCreate(NULL, width, height, 8, 0, space, kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
    CGColorSpaceRelease(space);
    _scale = scale;
    CGContextTranslateCTM(_ink, 0, height);
    CGContextScaleCTM(_ink, scale, -scale);
    CGContextSetLineCap(_ink, kCGLineCapRound);
    [self clear];
}
- (void)clear {
    if (_ink) CGContextClearRect(_ink, self.bounds);
    [self setNeedsDisplay];
}
- (void)drawRect:(CGRect)rect {
    if (!_ink) return;
    CGImageRef image = CGBitmapContextCreateImage(_ink);
    CGContextRef to = UIGraphicsGetCurrentContext();
    CGContextTranslateCTM(to, 0, self.bounds.size.height);
    CGContextScaleCTM(to, 1, -1);
    CGContextDrawImage(to, self.bounds, image);
    CGImageRelease(image);
}
- (NSString *)kind:(UITouch *)touch {
    switch (touch.type) {
    case UITouchTypePencil: return L(@"Apple Pencil");
    case UITouchTypeDirect: return L(@"Finger");
    case UITouchTypeIndirectPointer: return L(@"Pointer");
    default: return [NSString stringWithFormat:@"%ld", (long)touch.type];
    }
}
- (void)show:(UITouch *)touch phase:(const char *)phase {
    const CGPoint p = [touch preciseLocationInView:self];
    const double seconds = touch.timestamp - _began, rate = seconds > 0 ? _samples / seconds : 0;
    self.readout.text = [NSString stringWithFormat:@"%@: %@\n%@: %.3f / %.3f\n%@: %.1f°\n%@: %.1f°\n%@: %.1f, %.1f\n%@: %lu (%.0f Hz)",
        L(@"Type"), [self kind:touch], L(@"Force"), touch.force, touch.maximumPossibleForce, L(@"Altitude"), degrees(touch.altitudeAngle),
        L(@"Azimuth"), degrees([touch azimuthAngleInView:self]), L(@"Position"), p.x, p.y, L(@"Samples"), (unsigned long)_samples, rate];
    os_log(gLog, "%{public}s type=%ld x=%.1f y=%.1f force=%.3f max=%.3f altitude=%.1f azimuth=%.1f samples=%lu coalesced=%lu rate=%.0f force-range=%.3f:%.3f",
           phase, (long)touch.type, p.x, p.y, touch.force, touch.maximumPossibleForce, degrees(touch.altitudeAngle),
           degrees([touch azimuthAngleInView:self]), (unsigned long)_samples, (unsigned long)_coalesced, rate, _minimumForce, _maximumForce);
}
- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    UITouch *touch = touches.anyObject;
    _last = [touch preciseLocationInView:self];
    _began = touch.timestamp;
    _samples = 1;
    _coalesced = 0;
    _minimumForce = _maximumForce = touch.force;
    [self show:touch phase:"began"];
}
- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    UITouch *touch = touches.anyObject;
    for (UITouch *sample in [event coalescedTouchesForTouch:touch] ?: @[touch]) {
        const CGPoint p = [sample preciseLocationInView:self];
        const BOOL pencil = sample.type == UITouchTypePencil;
        const CGFloat force = sample.maximumPossibleForce > 0 ? sample.force / sample.maximumPossibleForce : 0.25;
        const CGFloat width = pencil ? 1 + 24 * force : 8, tilt = pencil ? sample.altitudeAngle / M_PI_2 : 1;
        _samples++;
        _minimumForce = MIN(_minimumForce, sample.force);
        _maximumForce = MAX(_maximumForce, sample.force);
        if (pencil) CGContextSetRGBStrokeColor(_ink, 0, 0, 0, 0.15 + 0.85 * tilt);
        else CGContextSetRGBStrokeColor(_ink, 0.1, 0.4, 1, 0.6);
        CGContextSetLineWidth(_ink, width);
        CGContextMoveToPoint(_ink, _last.x, _last.y);
        CGContextAddLineToPoint(_ink, p.x, p.y);
        CGContextStrokePath(_ink);
        [self setNeedsDisplayInRect:CGRectInset(CGRectStandardize(CGRectMake(_last.x, _last.y, p.x - _last.x, p.y - _last.y)), -width, -width)];
        _last = p;
    }
    _coalesced = MAX(_coalesced, [event coalescedTouchesForTouch:touch].count);
    // Ten lines a second, the whole stroke in the last one.
    if (_samples % 24 < [event coalescedTouchesForTouch:touch].count) [self show:touch phase:"moved"];
}
- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {[self show:touches.anyObject phase:"ended"];}
- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {[self show:touches.anyObject phase:"cancelled"];}
@end

@interface PencilTestController : UIViewController
@end
@implementation PencilTestController
- (void)loadView {
    Canvas *canvas = [[Canvas alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UILabel *readout = [UILabel new];
    readout.numberOfLines = 0;
    readout.font = [UIFont monospacedDigitSystemFontOfSize:20 weight:UIFontWeightRegular];
    readout.text = L(@"Draw with the pencil or a finger");
    UIButton *clear = [UIButton buttonWithConfiguration:[UIButtonConfiguration tintedButtonConfiguration]
                                          primaryAction:[UIAction actionWithTitle:L(@"Clear") image:nil identifier:nil handler:^(UIAction *action) {[canvas clear];}]];
    for (UIView *view in @[readout, clear]) {
        view.translatesAutoresizingMaskIntoConstraints = NO;
        [canvas addSubview:view];
    }
    [NSLayoutConstraint activateConstraints:@[
        [readout.topAnchor constraintEqualToAnchor:canvas.safeAreaLayoutGuide.topAnchor constant:16],
        [readout.leadingAnchor constraintEqualToAnchor:canvas.safeAreaLayoutGuide.leadingAnchor constant:24],
        [clear.topAnchor constraintEqualToAnchor:canvas.safeAreaLayoutGuide.topAnchor constant:16],
        [clear.trailingAnchor constraintEqualToAnchor:canvas.safeAreaLayoutGuide.trailingAnchor constant:-24]]];
    canvas.readout = readout;
    self.view = canvas;
}
@end

@interface PencilTestDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation PencilTestDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [PencilTestController new];
    [self.window makeKeyAndVisible];
    os_log(gLog, "ready");
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        gLog = os_log_create("tech.xvanturing.penciltest", "touch");
        return UIApplicationMain(argc, argv, nil, @"PencilTestDelegate");
    }
}
