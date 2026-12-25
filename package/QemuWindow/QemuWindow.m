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
#import <AppKit/AppKit.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdatomic.h>
#import <sys/mman.h>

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
    const char *window = getenv("QEMU_WINDOW_SHARED");
    const int file = window ? open(window, O_RDONLY) : -1;
    if (file >= 0) {
        void *page = mmap(NULL, 0x10000, PROT_READ, MAP_SHARED, file, 0);
        if (page != MAP_FAILED) _count = (const _Atomic uint64_t *)((const uint8_t *)page + 0x8000);
        close(file);
    }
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
    }];
}

__attribute__((constructor)) static void loaded(void) {
    unsetenv("DYLD_INSERT_LIBRARIES"); // for this process only
    dispatch_async(dispatch_get_main_queue(), ^{
        static QemuWindowFitter *fitter;
        fitter = [QemuWindowFitter new];
        [NSNotificationCenter.defaultCenter addObserver:fitter selector:@selector(resized:) name:NSWindowDidEndLiveResizeNotification object:nil];
        NSTimer *timer = [NSTimer timerWithTimeInterval:0.25 target:fitter selector:@selector(fit:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
        drawHere();
    });
}
