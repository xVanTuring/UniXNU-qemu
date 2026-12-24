// SPDX-License-Identifier: BSD-2-Clause-Patent
// Gives QEMU's window on this Mac a useful size. With zoom-to-fit QEMU keeps the size its window happens to have when the guest sets its
// screen, a few hundred points, and the user would have to drag it large on every start. run-qemu.py --display cocoa loads this library into
// QEMU (DYLD_INSERT_LIBRARIES): whenever the shape of the guest's screen changes, the window gets that shape, as large as the guest's screen in
// points but no larger than fits on this Mac's. Once the user has resized it, or made it full screen, it is left alone.
#import <AppKit/AppKit.h>

static NSWindow *guestWindow(void) {
    for (NSWindow *window in NSApp.windows)
        if (window.visible && (window.styleMask & NSWindowStyleMaskTitled) && window.contentAspectRatio.height > 0) return window;
    return nil;
}

@interface QemuWindowFitter : NSObject
@end
@implementation QemuWindowFitter {
    NSSize _shape;
    BOOL _users;
}
- (void)fit:(NSTimer *)timer {
    NSWindow *window = guestWindow();
    if (!window) return;
    if (_users || (window.styleMask & NSWindowStyleMaskFullScreen)) {[timer invalidate]; return;}
    const NSSize shape = window.contentAspectRatio;
    if (NSEqualSizes(shape, _shape)) return;
    _shape = shape;
    // iPadOS has two pixels to a point on a screen this wide, and so has the Mac's window then.
    const CGFloat points = shape.width >= 2000 ? 2 : 1;
    const NSRect free = (window.screen ?: NSScreen.mainScreen).visibleFrame;
    const NSRect inside = [window contentRectForFrameRect:free];
    const CGFloat scale = MIN(MIN(inside.size.width / shape.width, inside.size.height / shape.height), 1 / points);
    if (scale <= 0) return;
    const NSRect content = NSMakeRect(0, 0, floor(shape.width * scale), floor(shape.height * scale));
    NSRect frame = [window frameRectForContentRect:content];
    frame.origin = NSMakePoint(NSMidX(free) - frame.size.width / 2, NSMidY(free) - frame.size.height / 2);
    [window setFrame:frame display:YES];
}
- (void)resized:(NSNotification *)note {
    if (note.object == guestWindow()) _users = YES;
}
@end

__attribute__((constructor)) static void loaded(void) {
    unsetenv("DYLD_INSERT_LIBRARIES"); // for this process only
    dispatch_async(dispatch_get_main_queue(), ^{
        static QemuWindowFitter *fitter;
        fitter = [QemuWindowFitter new];
        [NSNotificationCenter.defaultCenter addObserver:fitter selector:@selector(resized:) name:NSWindowDidEndLiveResizeNotification object:nil];
        NSTimer *timer = [NSTimer timerWithTimeInterval:0.25 target:fitter selector:@selector(fit:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
    });
}
