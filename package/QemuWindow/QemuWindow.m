// SPDX-License-Identifier: BSD-2-Clause-Patent
// Gives QEMU's window on this Mac a useful size. With zoom-to-fit QEMU keeps the size its window happens to have when the guest sets its
// screen, a few hundred points, and the user would have to drag it large on every start. run-qemu.py --display cocoa loads this library into
// QEMU (DYLD_INSERT_LIBRARIES): whenever the shape of the guest's screen changes, the window gets that shape, as large as the guest's screen in
// points but no larger than fits on this Mac's. Once the user has resized it, or made it full screen, it is left alone.
//
// It also draws the picture. QEMU paints the whole of the guest's screen with Core Graphics for every frame, which holds the guest up (at
// 2736x2048 it drew 37-45 frames a second while a finger swiped), and reads it while the guest copies the next frame into it, so that a
// picture is part one frame, part the next. Here a view above QEMU's shows the same memory (ramfb is the guest's own) with this Mac's GPU,
// smoothed where the window is not as large as the picture. The guest counts its copies in the shared window (LegacyDisplayProbe.cpp): a new
// even number is a whole new frame, which a thread of its own takes with the GPU, and takes again if a copy began meanwhile. Nothing is drawn
// while nothing changes, except twice a second for what is written without the count: the loader, a panic. The view takes no events, so
// mouse and keys go to QEMU's as before. QEMU_WINDOW_PLAIN=1 leaves the drawing to QEMU, and so does anything this does not know.
#import <AVFoundation/AVFoundation.h>
#import <AppKit/AppKit.h>
#import <AudioToolbox/AudioToolbox.h>
#import <Hypervisor/Hypervisor.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdatomic.h>
#import <sys/mman.h>
#include "Speaker.h"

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

// The parts of pixman, which QEMU has loaded, for its image of the guest's screen.
typedef struct pixman_image Image;
static struct {
    int (*width)(Image *), (*height)(Image *), (*stride)(Image *);
    uint32_t (*format)(Image *);
    void *(*data)(Image *);
    Image *(*ref)(Image *);
    int (*unref)(Image *);
} pixman;
static bool findPixman(void) {
#define FIND(member, name) if (!(pixman.member = dlsym(RTLD_DEFAULT, "pixman_image_" name))) return false
    FIND(width, "get_width"); FIND(height, "get_height"); FIND(stride, "get_stride"); FIND(format, "get_format"); FIND(data, "get_data");
    FIND(ref, "ref"); FIND(unref, "unref");
#undef FIND
    return true;
}
enum {kXRGB = 0x20020888, kARGB = 0x20028888}; // PIXMAN_x8r8g8b8 and PIXMAN_a8r8g8b8: BGRA in memory

static NSString *const kShader = @"#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct V {float4 position [[position]]; float2 at;};\n"
    "vertex V corner(uint i [[vertex_id]]) {float2 p = float2((i << 1) & 2, i & 2); return {float4(p.x * 2 - 1, 1 - p.y * 2, 0, 1), p};}\n"
    "fragment float4 pixel(V v [[stage_in]], texture2d<float> screen [[texture(0)]]) {\n"
    "    constexpr sampler smooth(filter::linear, address::clamp_to_edge);\n"
    "    return float4(screen.sample(smooth, v.at).rgb, 1);\n"
    "}\n";

_Atomic unsigned long qemu_window_frames, qemu_window_torn; // drawn here, and taken again because a copy had begun; for a test to read
static __weak NSView *covered;    // QEMU's view while this draws in its place

// The first 64 KiB of the window the guest shares with this Mac (package/SharedWindow.cpp), or NULL.
static uint8_t *sharedPage(void) {
    static uint8_t *page;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *window = getenv("QEMU_WINDOW_SHARED");
        const int file = window ? open(window, O_RDWR) : -1;
        if (file < 0) return;
        void *mapped = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
        if (mapped != MAP_FAILED) page = mapped;
        close(file);
    });
    return page;
}

@interface QemuWindowPicture : NSView
@end
@implementation QemuWindowPicture {
    id<MTLDevice> _device;
    id<MTLCommandQueue> _queue;
    id<MTLRenderPipelineState> _pipeline;
    CAMetalLayer *_metal;
    const _Atomic uint64_t *_count;   // the guest's, or NULL without a shared window
    // Under the lock: what QEMU shows, and the size of this view in pixels.
    NSLock *_lock;
    Image *_image;
    id<MTLTexture> _texture;
    CGSize _size;
}
- (instancetype)initOver:(NSView *)view {
    if (!(self = [super initWithFrame:view.frame])) return nil;
    _lock = [NSLock new];
    _device = MTLCreateSystemDefaultDevice();
    _queue = [_device newCommandQueue];
    id<MTLLibrary> library = [_device newLibraryWithSource:kShader options:nil error:NULL];
    MTLRenderPipelineDescriptor *descriptor = [MTLRenderPipelineDescriptor new];
    descriptor.vertexFunction = [library newFunctionWithName:@"corner"];
    descriptor.fragmentFunction = [library newFunctionWithName:@"pixel"];
    descriptor.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    if (library) _pipeline = [_device newRenderPipelineStateWithDescriptor:descriptor error:NULL];
    if (!_queue || !_pipeline) return nil;
    if (sharedPage()) _count = (const _Atomic uint64_t *)(sharedPage() + 0x8000);
    _metal = [CAMetalLayer layer];
    _metal.device = _device;
    _metal.pixelFormat = MTLPixelFormatBGRA8Unorm;
    _metal.framebufferOnly = YES;
    _metal.opaque = YES;
    _metal.maximumDrawableCount = 2; // a third would only add a frame's delay
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    _metal.colorspace = space;
    CGColorSpaceRelease(space);
    self.layer = _metal;
    self.wantsLayer = YES;
    self.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [self measure];
    return self;
}
- (NSView *)hitTest:(NSPoint)point {return nil;}
- (void)measure {
    const CGFloat scale = self.window ? self.window.backingScaleFactor : 2;
    _metal.contentsScale = scale;
    [_lock lock];
    _size = CGSizeMake(MAX(1, round(self.bounds.size.width * scale)), MAX(1, round(self.bounds.size.height * scale)));
    [_lock unlock];
}
- (void)setFrameSize:(NSSize)size {[super setFrameSize:size]; [self measure];}
- (void)viewDidMoveToWindow {[super viewDidMoveToWindow]; [self measure];}
- (void)viewDidChangeBackingProperties {[super viewDidChangeBackingProperties]; [self measure];}
// A texture over the memory of QEMU's image, which this keeps for as long as the GPU may read it. False: QEMU has to draw this one.
- (BOOL)take:(Image *)image {
    [_lock lock]; // the thread waits for its GPU work under it
    if (_image) pixman.unref(_image);
    _image = image ? pixman.ref(image) : NULL;
    _texture = nil;
    if (image && (pixman.format(image) == kXRGB || pixman.format(image) == kARGB)) {
        const NSUInteger width = pixman.width(image), height = pixman.height(image), row = pixman.stride(image);
        const uintptr_t data = (uintptr_t)pixman.data(image), start = data & ~(uintptr_t)(vm_page_size - 1);
        const NSUInteger alignment = [_device minimumLinearTextureAlignmentForPixelFormat:MTLPixelFormatBGRA8Unorm];
        if (data && row % alignment == 0 && (data - start) % alignment == 0) {
            id<MTLBuffer> buffer = [_device newBufferWithBytesNoCopy:(void *)start length:round_page(data - start + row * height)
                                                            options:MTLResourceStorageModeShared deallocator:nil];
            MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:width
                                                                                                height:height mipmapped:NO];
            descriptor.storageMode = MTLStorageModeShared;
            _texture = [buffer newTextureWithDescriptor:descriptor offset:data - start bytesPerRow:row];
        }
    }
    const BOOL taken = _texture != nil;
    [_lock unlock];
    return taken;
}
- (void)run {
    pthread_setname_np("QemuWindow");
    id<MTLTexture> frame, source;     // the last whole frame, and the memory it is from
    uint64_t shown = 0;               // its number
    CGSize size = CGSizeZero;         // of the picture on the screen
    double drawn = 0;
    for (;;) @autoreleasepool {
        const uint64_t count = _count ? atomic_load(_count) : 0;
        const double now = CACurrentMediaTime(), waited = now - drawn;
        [_lock lock];
        const CGSize wanted = _size;
        const BOOL other = _texture != source, resized = !CGSizeEqualToSize(wanted, size);
        // A new whole frame at once; without the guest's count 30 times a second; else twice, whatever the count says.
        const BOOL due = _texture && (other || (count && !(count & 1) && count != shown) || waited > (count ? 0.5 : 1.0 / 30));
        BOOL taken = NO;
        if (due) {
            if (other || !frame) {
                source = _texture;
                MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                                     width:source.width height:source.height mipmapped:NO];
                descriptor.storageMode = MTLStorageModePrivate;
                descriptor.usage = MTLTextureUsageShaderRead;
                frame = [_device newTextureWithDescriptor:descriptor];
            }
            // Until no copy has begun meanwhile; the guest needs a few milliseconds of its 16 for one.
            for (int attempt = 0; attempt < 8 && !taken; attempt++) {
                uint64_t before = count;
                for (int i = 0; i < 100 && _count && ((before = atomic_load(_count)) & 1); i++) usleep(100);
                id<MTLCommandBuffer> commands = [_queue commandBuffer];
                id<MTLBlitCommandEncoder> encoder = [commands blitCommandEncoder];
                [encoder copyFromTexture:source toTexture:frame];
                [encoder endEncoding];
                [commands commit];
                [commands waitUntilCompleted];
                taken = !_count || (before & 1) || atomic_load(_count) == before;
                if (taken) shown = before; else qemu_window_torn++;
            }
        }
        [_lock unlock];
        if (!frame || (!taken && !resized)) {usleep(waited > 1 ? 2000 : 500); continue;}
        if (!CGSizeEqualToSize(_metal.drawableSize, wanted)) _metal.drawableSize = wanted;
        id<CAMetalDrawable> drawable = [_metal nextDrawable]; // waits for the screen, a second at most
        if (!drawable) {usleep(50000); shown = 0; continue;}
        MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
        pass.colorAttachments[0].texture = drawable.texture;
        pass.colorAttachments[0].loadAction = MTLLoadActionDontCare;
        pass.colorAttachments[0].storeAction = MTLStoreActionStore;
        id<MTLCommandBuffer> commands = [_queue commandBuffer];
        id<MTLRenderCommandEncoder> encoder = [commands renderCommandEncoderWithDescriptor:pass];
        [encoder setRenderPipelineState:_pipeline];
        [encoder setFragmentTexture:frame atIndex:0];
        [encoder drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [encoder endEncoding];
        [commands presentDrawable:drawable];
        [commands commit];
        size = wanted;
        drawn = now;
        qemu_window_frames++;
    }
}
@end
static QemuWindowPicture *picture;

// QEMU's view. What it paints Core Animation draws later, much later while the view is covered, and QEMU paints from the memory of an image it
// may have freed by then: it crashed when the guest changed its screen's size and when the user moved the window. So this paints for it, from
// a copy, and nothing while the view is covered.
static Ivar shownImage;
static Image *imageOf(NSView *view) {return *(Image **)((uint8_t *)(__bridge void *)view + ivar_getOffset(shownImage));}
static void paint(NSView *view, __unused SEL selector, NSRect rect) {
    CGContextRef context = NSGraphicsContext.currentContext.CGContext;
    CGContextSetRGBFillColor(context, 0, 0, 0, 1);
    CGContextFillRect(context, rect);
    Image *image = imageOf(view);
    if (view == covered || !image || (pixman.format(image) != kXRGB && pixman.format(image) != kARGB)) return;
    const size_t width = pixman.width(image), height = pixman.height(image), row = pixman.stride(image);
    CFDataRef copy = CFDataCreate(NULL, pixman.data(image), row * height);
    CGDataProviderRef provider = CGDataProviderCreateWithCFData(copy);
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGImageRef picture = CGImageCreate(width, height, 8, 32, row, space, kCGBitmapByteOrder32Little | kCGImageAlphaNoneSkipFirst, provider, NULL,
                                       false, kCGRenderingIntentDefault);
    CGContextDrawImage(context, view.bounds, picture);
    CGImageRelease(picture);
    CGColorSpaceRelease(space);
    CGDataProviderRelease(provider);
    CFRelease(copy);
}
static void (*originalDirty)(id, SEL, NSRect);
static void dirty(NSView *view, SEL selector, NSRect rect) {
    if (view != covered) originalDirty(view, selector, rect);
}
// QEMU's image of the screen: a new one when the guest's screen has another size, or the user chooses another console.
static void (*originalSwitch)(id, SEL, Image *);
static void show(NSView *view, Image *image) {
    const BOOL taken = [picture take:image];
    picture.hidden = !taken;
    covered = taken ? view : nil;
    if (!taken) view.needsDisplay = YES;
}
static void switched(NSView *view, SEL selector, Image *image) {
    originalSwitch(view, selector, image);
    if (picture) show(view, image);
}
// The gestures of the trackpad, and the wheel of a mouse, as fingers on the guest's screen (package/VirtioInput.cpp takes them from a ring in the
// shared window; QEMU has one pointer only). Scrolling is one finger that drags, as everything on an iPad scrolls with one; with Shift it is two,
// for a canvas on which one finger draws. Pinching and turning are two fingers, and a double tap with two fingers is one with one. The finger
// goes where the fingers on the trackpad go, that is, the content moves as it would on this Mac; "Reverse Scrolling" in the View menu turns
// it round. When the fingers leave the trackpad the finger is lifted, and iPadOS lets the content run on by itself.
static NSString *const kReverse = @"UniXNUReverseScrolling";
typedef struct {
    uint64_t magic, written, read, reserved[5];
    struct {uint32_t count, reserved; struct {uint16_t id, x, y, reserved;} fingers[5];} ring[64];
} Fingers;
enum {kScrolling = 1, kPinching = 2, kTurning = 4};

@interface QemuGestures : NSObject
@end
@implementation QemuGestures {
    __weak NSView *_view;
    volatile Fingers *_fingers;
    unsigned _active;            // the gestures under way
    unsigned _count;             // the fingers on the screen
    unsigned _wanted;            // and how many this gesture has
    NSPoint _middle, _pending;   // in points of QEMU's view, y down; what a scroll has moved before its finger comes down
    CGFloat _apart, _angle;      // two fingers: half the way between them, and the direction
    NSTimer *_wheel;             // a mouse's wheel has no end: the finger is lifted a moment after its last step
    NSPoint _toGo;
}
- (instancetype)initWithView:(NSView *)view {
    if (!(self = [super init]) || !sharedPage()) return nil;
    _view = view;
    _fingers = (volatile Fingers *)(sharedPage() + 0x9000);
    return self;
}
- (BOOL)ready {return _fingers->magic == 0x31535245474e4946;}
- (void)send:(unsigned)count {
    const NSSize size = _view.frame.size;
    volatile typeof(_fingers->ring[0]) *set = &_fingers->ring[_fingers->written % 64];
    set->count = count;
    for (unsigned i = 0; i < count; i++) {
        const CGFloat side = count == 1 ? 0 : i ? 1 : -1;
        const CGFloat x = _middle.x + side * _apart * cos(_angle), y = _middle.y + side * _apart * sin(_angle);
        set->fingers[i].id = i;
        set->fingers[i].x = lround(MIN(MAX(x / size.width, 0), 1) * 0x7fff);
        set->fingers[i].y = lround(MIN(MAX(y / size.height, 0), 1) * 0x7fff);
    }
    atomic_thread_fence(memory_order_release);
    _fingers->written = _fingers->written + 1;
    _count = count;
}
- (void)lift {
    if (_count) [self send:0];
    _active = 0;
    [_wheel invalidate];
    _wheel = nil;
}
- (void)startAt:(NSEvent *)event fingers:(unsigned)count {
    const NSPoint p = [_view.superview convertPoint:event.locationInWindow fromView:nil];
    const NSRect frame = _view.frame;
    _middle = NSMakePoint(p.x - frame.origin.x, NSMaxY(frame) - p.y);
    _apart = 60;
    _angle = 0;
    _pending = NSZeroPoint;
    _wanted = count;
}
- (void)moveBy:(NSPoint)by {
    // The finger comes down with the first real movement: one that rests is a long press to iPadOS.
    if (!_count) {
        _pending.x += by.x;
        _pending.y += by.y;
        if (hypot(_pending.x, _pending.y) < 4) return;
        by = _pending;
        [self send:_wanted];
    }
    _middle.x += by.x;
    _middle.y += by.y;
    const NSSize size = _view.frame.size;
    if (_middle.x < 1 || _middle.y < 1 || _middle.x > size.width - 1 || _middle.y > size.height - 1) {
        // At the edge the finger is lifted and comes down again in the middle of the way it has.
        [self send:0];
        _middle = NSMakePoint(by.x ? size.width / 2 : _middle.x, by.y ? size.height / 2 : _middle.y);
        _middle.x = MIN(MAX(_middle.x, size.width * 0.1), size.width * 0.9);
        _middle.y = MIN(MAX(_middle.y, size.height * 0.1), size.height * 0.9);
    }
    [self send:_wanted];
}
- (void)wheelStep:(NSTimer *)timer {
    const NSPoint step = NSMakePoint(_toGo.x * 0.25, _toGo.y * 0.25);
    _toGo.x -= step.x;
    _toGo.y -= step.y;
    if (hypot(_toGo.x, _toGo.y) > 0.5) {[self moveBy:step]; return;}
    // Still for a moment, then lifted: the content stays where the wheel has put it.
    if ([timer.userInfo[@"last"] timeIntervalSinceNow] > -0.12) {if (_count) [self send:_wanted]; return;}
    [self lift];
}
- (void)scroll:(NSEvent *)event {
    const CGFloat way = [NSUserDefaults.standardUserDefaults boolForKey:kReverse] ? -1 : 1;
    NSPoint by = NSMakePoint(event.scrollingDeltaX * way, event.scrollingDeltaY * way);
    const unsigned fingers = event.modifierFlags & NSEventModifierFlagShift ? 2 : 1;
    if (event.phase == NSEventPhaseNone && event.momentumPhase == NSEventPhaseNone) { // a wheel
        if (!event.hasPreciseScrollingDeltas) {by.x *= 24; by.y *= 24;}
        if (!_wheel) {
            if (_active) return;
            [self startAt:event fingers:fingers];
            _active = kScrolling;
            _toGo = NSZeroPoint;
            _wheel = [NSTimer timerWithTimeInterval:1.0 / 120 target:self selector:@selector(wheelStep:) userInfo:[NSMutableDictionary dictionary] repeats:YES];
            [NSRunLoop.mainRunLoop addTimer:_wheel forMode:NSRunLoopCommonModes];
        }
        _wheel.userInfo[@"last"] = NSDate.date;
        _toGo.x += by.x;
        _toGo.y += by.y;
        return;
    }
    if (event.momentumPhase != NSEventPhaseNone) return; // iPadOS has its own
    if (event.phase & NSEventPhaseBegan) {
        [self lift];
        [self startAt:event fingers:fingers];
        _active = kScrolling;
    }
    if (_active != kScrolling || _wheel) return;
    if (event.phase & (NSEventPhaseEnded | NSEventPhaseCancelled)) {[self lift]; return;}
    [self moveBy:by];
}
- (void)twoFingers:(NSEvent *)event gesture:(unsigned)gesture {
    if (event.phase & NSEventPhaseBegan) {
        if (!(_active & (kPinching | kTurning))) {
            [self lift];
            [self startAt:event fingers:2];
            [self send:2];
        }
        _active |= gesture;
    }
    if (!(_active & gesture)) return;
    if (gesture == kPinching) _apart = MIN(MAX(_apart * (1 + event.magnification), 12), _view.frame.size.height * 0.48);
    else _angle -= event.rotation * M_PI / 180; // counterclockwise there, and y goes down here
    [self send:2];
    if (event.phase & (NSEventPhaseEnded | NSEventPhaseCancelled)) {
        _active &= ~gesture;
        if (!_active) [self lift];
    }
}
- (void)doubleTap:(NSEvent *)event {
    [self lift];
    [self startAt:event fingers:1];
    for (int i = 0; i < 4; i++)
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, i * 60 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{[self send:i % 2 ? 0 : 1];});
}
// Whether the event was one of these.
- (BOOL)take:(NSEvent *)event {
    switch (event.type) {
        case NSEventTypeScrollWheel: case NSEventTypeMagnify: case NSEventTypeRotate: case NSEventTypeSmartMagnify: break;
        default: return NO;
    }
    if (event.window != _view.window || !self.ready) return NO;
    const NSPoint p = [_view.superview convertPoint:event.locationInWindow fromView:nil];
    if (!_active && !NSPointInRect(p, _view.frame)) return NO;
    if (event.type == NSEventTypeScrollWheel) [self scroll:event];
    else if (event.type == NSEventTypeMagnify) [self twoFingers:event gesture:kPinching];
    else if (event.type == NSEventTypeRotate) [self twoFingers:event gesture:kTurning];
    else [self doubleTap:event];
    return YES;
}
- (void)reverse:(NSMenuItem *)item {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults setBool:![defaults boolForKey:kReverse] forKey:kReverse];
    item.state = [defaults boolForKey:kReverse] ? NSControlStateValueOn : NSControlStateValueOff;
}
- (void)addMenu {
    NSMenu *menu = [NSApp.mainMenu itemWithTitle:@"View"].submenu;
    if (!menu) return;
    const BOOL chinese = [NSLocale.preferredLanguages.firstObject hasPrefix:@"zh"];
    NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:chinese ? @"反转滚动方向" : @"Reverse Scrolling" action:@selector(reverse:) keyEquivalent:@""];
    item.target = self;
    item.state = [NSUserDefaults.standardUserDefaults boolForKey:kReverse] ? NSControlStateValueOn : NSControlStateValueOff;
    [menu addItem:NSMenuItem.separatorItem];
    [menu addItem:item];
}
@end
static QemuGestures *gestures;
static bool (*originalHandle)(id, SEL, NSEvent *);
static bool handled(NSView *view, SEL selector, NSEvent *event) {
    return [gestures take:event] || originalHandle(view, selector, event);
}

// The guest's sound (package/Sound.cpp): its speaker's ring in the shared window, on this Mac's output, with QEMU_WINDOW_SOUND=1; and with
// QEMU_WINDOW_MICROPHONE=1 this Mac's microphone in the other ring, only while an application in the guest records. Speaker.h keeps the reserve.
typedef struct {
    uint64_t magic;
    uint32_t playing, recording;
    _Atomic uint64_t written, micWritten, micRead;
    uint32_t volume;
} Sound;
enum {kMicFrames = 2048};
static struct {
    volatile Sound *state;
    const int16_t *speaker;
    int16_t *microphone;
    AudioUnit output;
    AVCaptureSession *input;
    Speaker out;
    _Atomic bool runs;
    unsigned idle;
} sound;
static OSStatus play(void *context __unused, AudioUnitRenderActionFlags *flags, const AudioTimeStamp *when __unused, UInt32 bus __unused, UInt32 count,
                     AudioBufferList *list) {
    if (!speakerRender(&sound.out, list->mBuffers[0].mData, count, sound.state->playing)) *flags |= kAudioUnitRenderAction_OutputIsSilence;
    return noErr;
}
// Copies the guest's frames while the output runs: its own ring is over in 64 ms.
static void *copySpeaker(void *context __unused) {
    pthread_setname_np("QemuSpeaker");
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    for (;;) {
        const bool runs = atomic_load_explicit(&sound.runs, memory_order_acquire);
        if (runs) speakerTake(&sound.out, sound.speaker, atomic_load_explicit(&sound.state->written, memory_order_acquire));
        usleep(runs ? 3000 : 20000);
    }
    return NULL;
}
static bool openOutput(void) {
    const AudioComponentDescription wanted = {.componentType = kAudioUnitType_Output, .componentSubType = kAudioUnitSubType_DefaultOutput,
                                              .componentManufacturer = kAudioUnitManufacturer_Apple};
    const AudioStreamBasicDescription format = {.mSampleRate = 48000, .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked, .mBytesPerPacket = 4, .mFramesPerPacket = 1, .mBytesPerFrame = 4,
        .mChannelsPerFrame = 2, .mBitsPerChannel = 16};
    const AURenderCallbackStruct callback = {.inputProc = play};
    AudioComponent component = AudioComponentFindNext(NULL, &wanted);
    return component && !AudioComponentInstanceNew(component, &sound.output) &&
        !AudioUnitSetProperty(sound.output, kAudioUnitProperty_StreamFormat, kAudioUnitScope_Input, 0, &format, sizeof format) &&
        !AudioUnitSetProperty(sound.output, kAudioUnitProperty_SetRenderCallback, kAudioUnitScope_Input, 0, &callback, sizeof callback) &&
        !AudioUnitInitialize(sound.output);
}
// This Mac's microphone in portions of some 10 ms, already as the guest takes them (an AVAudioEngine tap gives 100 ms at a time, more than the
// ring holds). macOS asks for permission for the program that started QEMU.
@interface QemuMicrophone : NSObject <AVCaptureAudioDataOutputSampleBufferDelegate>
@end
@implementation QemuMicrophone
- (void)captureOutput:(AVCaptureOutput *)output didOutputSampleBuffer:(CMSampleBufferRef)sample fromConnection:(AVCaptureConnection *)connection {
    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    int16_t frames[kMicFrames];
    const size_t bytes = block ? MIN(CMBlockBufferGetDataLength(block), sizeof frames) : 0;
    if (!bytes || CMBlockBufferCopyDataBytes(block, 0, bytes, frames)) return;
    uint64_t written = atomic_load(&sound.state->micWritten);
    for (size_t i = 0; i < bytes / 2; i++) sound.microphone[written++ % kMicFrames] = frames[i];
    atomic_store_explicit(&sound.state->micWritten, written, memory_order_release);
}
@end
static void openMicrophone(void) {
    static QemuMicrophone *receiver;
    receiver = receiver ?: [QemuMicrophone new];
    AVCaptureDevice *device = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeAudio];
    AVCaptureDeviceInput *from = device ? [AVCaptureDeviceInput deviceInputWithDevice:device error:nil] : nil;
    AVCaptureAudioDataOutput *to = [AVCaptureAudioDataOutput new];
    to.audioSettings = @{AVFormatIDKey: @(kAudioFormatLinearPCM), AVSampleRateKey: @48000, AVNumberOfChannelsKey: @1, AVLinearPCMBitDepthKey: @16,
                         AVLinearPCMIsFloatKey: @NO, AVLinearPCMIsBigEndianKey: @NO, AVLinearPCMIsNonInterleaved: @NO};
    [to setSampleBufferDelegate:receiver queue:dispatch_queue_create("QemuMicrophone", DISPATCH_QUEUE_SERIAL)];
    sound.input = [AVCaptureSession new];
    if (!from || ![sound.input canAddInput:from] || ![sound.input canAddOutput:to]) {
        fprintf(stderr, "qemu-window: no microphone on this Mac, or no permission to use it\n");
        return;
    }
    [sound.input addInput:from];
    [sound.input addOutput:to];
    [sound.input startRunning];
}
static void followSound(void) {
    const bool speaker = getenv("QEMU_WINDOW_SOUND"), microphone = getenv("QEMU_WINDOW_MICROPHONE");
    if (!sharedPage() || !(speaker || microphone)) return;
    sound.state = (volatile Sound *)(sharedPage() + 0xb800);
    sound.microphone = (int16_t *)(sharedPage() + 0xc000);
    sound.speaker = (const int16_t *)(sharedPage() + 0xd000);
    static dispatch_source_t timer;
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_queue_create("QemuSound", DISPATCH_QUEUE_SERIAL));
    dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        if (sound.state->magic != 0x31444e554f535145) return;       // "EQSOUND1"
        // The Mac's devices are open while the guest uses its own, and two seconds longer.
        const bool playing = sound.state->playing;
        sound.idle = playing ? 0 : sound.idle + 1;
        if (speaker && playing && !sound.runs) {
            if (!sound.output && !openOutput()) return;
            speakerStart(&sound.out, atomic_load(&sound.state->written));
            static pthread_t copying;
            if (!copying && pthread_create(&copying, NULL, copySpeaker, NULL)) return;
            sound.runs = !AudioOutputUnitStart(sound.output);
        } else if (sound.runs && sound.idle > 100) {
            AudioOutputUnitStop(sound.output);
            sound.runs = false;
        }
        if (microphone && sound.state->recording && !sound.input) openMicrophone();
        else if (sound.input && !sound.state->recording) {
            [sound.input stopRunning];
            sound.input = nil;
        }
    });
    dispatch_resume(timer);
}

static NSView *viewOfClass(NSView *view, Class class) {
    if ([view isKindOfClass:class]) return view;
    for (NSView *child in view.subviews) {
        NSView *found = viewOfClass(child, class);
        if (found) return found;
    }
    return nil;
}
static IMP replace(Class class, SEL selector, IMP with) {
    Method method = class_getInstanceMethod(class, selector);
    const IMP original = method_getImplementation(method);
    class_replaceMethod(class, selector, with, method_getTypeEncoding(method));
    return original;
}
static void drawHere(void) {
    Class class = NSClassFromString(@"QemuCocoaView");
    shownImage = class ? class_getInstanceVariable(class, "pixman_image") : NULL;
    const SEL switchSurface = NSSelectorFromString(@"switchSurface:");
    if (!shownImage || ![class instancesRespondToSelector:switchSurface] || !findPixman()) return;
    replace(class, @selector(drawRect:), (IMP)paint);
    originalSwitch = (void (*)(id, SEL, Image *))replace(class, switchSurface, (IMP)switched);
    if (getenv("QEMU_WINDOW_PLAIN")) return;
    [NSTimer scheduledTimerWithTimeInterval:0.05 repeats:YES block:^(NSTimer *timer) {
        NSView *view = viewOfClass(guestWindow().contentView, class);
        if (!view) return;
        [timer invalidate];
        picture = [[QemuWindowPicture alloc] initOver:view];
        if (!picture) return;
        originalDirty = (void (*)(id, SEL, NSRect))replace(class, @selector(setNeedsDisplayInRect:), (IMP)dirty);
        [view.superview addSubview:picture positioned:NSWindowAbove relativeTo:view];
        show(view, imageOf(view));
        NSThread *thread = [[NSThread alloc] initWithTarget:picture selector:@selector(run) object:nil];
        thread.qualityOfService = NSQualityOfServiceUserInteractive;
        [thread start];
        gestures = [[QemuGestures alloc] initWithView:view];
        const SEL handle = NSSelectorFromString(@"handleEvent:");
        if (gestures && [class instancesRespondToSelector:handle]) {
            originalHandle = (bool (*)(id, SEL, NSEvent *))replace(class, handle, (IMP)handled);
            [gestures addMenu];
        }
    }];
}

// The guest's CPUs are threads of QEMU with the priority of any program's, that of a build in the background: on a busy Mac they stood still for
// up to 174 ms, which is heard and seen. Each thread that makes a CPU gets that of what the user is doing.
static hv_return_t createCPU(hv_vcpu_t *cpu, hv_vcpu_exit_t **exit, hv_vcpu_config_t config) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    return hv_vcpu_create(cpu, exit, config);
}
__attribute__((used, section("__DATA,__interpose"))) static const struct {const void *ours, *theirs;} interposed[] = {
    {(const void *)createCPU, (const void *)hv_vcpu_create},
};

__attribute__((constructor)) static void loaded(void) {
    unsetenv("DYLD_INSERT_LIBRARIES"); // for this process only
    dispatch_async(dispatch_get_main_queue(), ^{
        static QemuWindowFitter *fitter;
        fitter = [QemuWindowFitter new];
        [NSNotificationCenter.defaultCenter addObserver:fitter selector:@selector(resized:) name:NSWindowDidEndLiveResizeNotification object:nil];
        NSTimer *timer = [NSTimer timerWithTimeInterval:0.25 target:fitter selector:@selector(fit:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
        drawHere();
        followSound();
    });
}
