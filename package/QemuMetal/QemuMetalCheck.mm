// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host instrument (scripts/build-qemu-metal.py check): this Mac's QuartzCore renders one layer tree twice through CARenderer, once on this
// Mac's own Metal device and once on NativeMetal's frontend over QemuMetalRemote.cpp (the window, qemu-metal-host, this Mac's GPU again),
// and the two pictures must agree. The tree takes the renderer's usual paths: solid layers, opacity, rounded corners and borders, a shadow,
// an image's contents (a texture upload) and text. No Core Image filter: this Mac's Core Image takes newer paths than iPadOS 17's (Metal
// Performance Shaders for a blur, newLibraryWithDescriptor: for its kernels), so iPadOS's library paths (QemuMetalLibraries.mm) are not what it
// would check. The Mac's QuartzCore is not the guest's: this checks the wire and the host, not iPadOS.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreImage/CoreImage.h>
#import <ImageIO/ImageIO.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <sys/mman.h>
#include <unistd.h>
#include <array>
#include <initializer_list>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>
#include <vector>
#include "NativeBridgeMetalFrontend.h"

static CGColorRef color(CGFloat r, CGFloat g, CGFloat b, CGFloat a) {
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    const CGFloat c[] = {r, g, b, a};
    CGColorRef made = CGColorCreate(space, c);
    CGColorSpaceRelease(space);
    return (CGColorRef)CFAutorelease(made);
}
static CGImageRef checker(size_t side) {
    std::vector<uint32_t> pixels(side * side);
    for (size_t y = 0; y < side; y++)
        for (size_t x = 0; x < side; x++) pixels[y * side + x] = ((x / 8 + y / 8) & 1) ? 0xff2080e0u : 0xfff0d020u;
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    CGContextRef context = CGBitmapContextCreate(pixels.data(), side, side, 8, side * 4, space,
                                                 kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
    CGImageRef image = CGBitmapContextCreateImage(context);
    CGContextRelease(context);
    CGColorSpaceRelease(space);
    return (CGImageRef)CFAutorelease(image);
}
static CALayer *scene(CGFloat side) {
    CALayer *root = [CALayer layer];
    root.frame = CGRectMake(0, 0, side, side);
    root.backgroundColor = color(0.1, 0.2, 0.6, 1);
    CALayer *card = [CALayer layer];
    card.frame = CGRectMake(16, 16, 96, 64);
    card.backgroundColor = color(1, 1, 1, 1);
    card.cornerRadius = 12;
    card.shadowOpacity = 0.6;
    card.shadowRadius = 6;
    card.shadowOffset = CGSizeMake(0, 4);
    [root addSublayer:card];
    CALayer *image = [CALayer layer];
    image.frame = CGRectMake(136, 16, 96, 96);
    image.contents = (__bridge id)checker(64);
    image.cornerRadius = 20;
    image.masksToBounds = YES;
    [root addSublayer:image];
    CATextLayer *text = [CATextLayer layer];
    text.frame = CGRectMake(16, 128, 224, 40);
    text.string = @"QEMU Metal 12:34";
    text.fontSize = 24;
    text.foregroundColor = color(1, 1, 0.8, 1);
    text.contentsScale = 1;
    [root addSublayer:text];
    CALayer *veil = [CALayer layer];
    veil.frame = CGRectMake(64, 64, 128, 128);
    veil.backgroundColor = color(0, 1, 0.3, 0.5);
    [root addSublayer:veil];
    CALayer *rounded = [CALayer layer];
    rounded.frame = CGRectMake(24, 184, 208, 56);
    rounded.backgroundColor = color(1, 0.4, 0.2, 0.9);
    rounded.cornerRadius = 9;
    rounded.borderWidth = 3;
    rounded.borderColor = color(1, 1, 1, 0.8);
    [root addSublayer:rounded];
    return root;
}
// The tree rendered on the device, as BGRA rows; empty when something failed.
static std::vector<uint8_t> render(id<MTLDevice> device, NSUInteger side) {
    MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:side height:side mipmapped:NO];
    d.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    d.storageMode = MTLStorageModeShared;
    id<MTLTexture> target = [device newTextureWithDescriptor:d];
    id<MTLCommandQueue> queue = [device newCommandQueue];
    if (!target || !queue) return {};
    CARenderer *renderer = [CARenderer rendererWithMTLTexture:target options:@{kCARendererMetalCommandQueue: queue}];
    if (!renderer) return {};
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    renderer.layer = scene(side);
    renderer.bounds = CGRectMake(0, 0, side, side);
    [CATransaction commit];
    // The renderer only sees committed trees.
    [CATransaction flush];
    for (int frame = 0; frame < 2; frame++) {
        [renderer beginFrameAtTime:CACurrentMediaTime() timeStamp:NULL];
        [renderer addUpdateRect:renderer.bounds];
        [renderer render];
        [renderer endFrame];
    }
    id<MTLCommandBuffer> last = [queue commandBuffer];
    [last commit];
    [last waitUntilCompleted];
    std::vector<uint8_t> pixels(side * side * 4);
    [target getBytes:pixels.data() bytesPerRow:side * 4 fromRegion:MTLRegionMake2D(0, 0, side, side) mipmapLevel:0];
    return pixels;
}
static void save(const std::vector<uint8_t> &pixels, NSUInteger side, const char *path) {
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    CGContextRef context = CGBitmapContextCreate((void *)pixels.data(), side, side, 8, side * 4, space,
                                                 kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little);
    CGImageRef image = CGBitmapContextCreateImage(context);
    CGImageDestinationRef file = CGImageDestinationCreateWithURL((__bridge CFURLRef)[NSURL fileURLWithPath:@(path)], CFSTR("public.png"), 1, nullptr);
    CGImageDestinationAddImage(file, image, nullptr);
    CGImageDestinationFinalize(file);
    CFRelease(file);
    CGImageRelease(image);
    CGContextRelease(context);
    CGColorSpaceRelease(space);
}

static void onMissing(const char *cls, const char *sel) {std::fprintf(stderr, "missing selector: %s %s\n", cls, sel);}
extern "C" void qemu_metal_complete_frontend(void *device);
extern "C" bool qemu_metal_answer(const char *selector, uint64_t *value);
extern "C" void qemu_metal_add_libraries(Class device);
extern "C" void qemu_metal_answer_gaps(Class cls);
extern "C" void qemu_metal_give_limits(Class device);
// Device queries this Mac's QuartzCore sends that the frontend's device (the guest's) does not answer: every argument-less count of this
// Mac's own device class it lacks answers as this Mac's device does. Feature flags stay the device's own (QemuMetalRemote.cpp kFlags): a
// flag answered YES here sends the renderer to objects the frontend does not make (tile pipelines). Instrument only.
static id gMacDevice;
static NSUInteger macCount(id, SEL selector) {return ((NSUInteger (*)(id, SEL))objc_msgSend)(gMacDevice, selector);}
// The frontend refuses a pipeline with an error and no log; the instrument prints the error.
static IMP gComputeWithDescriptor;
static id loggedCompute(id self, SEL cmd, MTLComputePipelineDescriptor *d, MTLPipelineOption options, id *reflection, NSError **error) {
    NSError *local = nil;
    id made = ((id (*)(id, SEL, id, MTLPipelineOption, id *, NSError **))gComputeWithDescriptor)(self, cmd, d, options, reflection, &local);
    if (!made) std::fprintf(stderr, "compute pipeline %s refused: %s\n", d.label.UTF8String ?: "?", local.localizedDescription.UTF8String ?: "?");
    if (error) *error = local;
    return made;
}
static void answerMacQueries(id device) {
    // The selectors the frontend lacks are answered as on the guest (QemuMetalGaps.mm), named in the host's log.
    qemu_metal_answer_gaps(objc_getClass("NBObject"));
    qemu_metal_answer_gaps(object_getClass(device));
    qemu_metal_give_limits(object_getClass(device));
    Method compute = class_getInstanceMethod(object_getClass(device), @selector(newComputePipelineStateWithDescriptor:options:reflection:error:));
    gComputeWithDescriptor = method_setImplementation(compute, (IMP)loggedCompute);
    for (Class cls = object_getClass(gMacDevice); cls && cls != [NSObject class]; cls = class_getSuperclass(cls)) {
        unsigned count = 0;
        Method *methods = class_copyMethodList(cls, &count);
        for (unsigned i = 0; i < count; i++) {
            SEL selector = method_getName(methods[i]);
            const char *types = method_getTypeEncoding(methods[i]);
            if (!types || strchr(sel_getName(selector), ':') || strcmp(types + 1, "16@0:8") || [device respondsToSelector:selector]) continue;
            if (strchr("QqIi", types[0])) class_addMethod(object_getClass(device), selector, (IMP)macCount, "Q16@0:8");
        }
        free(methods);
    }
}

// argv: the directory for the two pictures.
int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) return 2;
        const NSUInteger side = 256;
        gMacDevice = MTLCreateSystemDefaultDevice();
        std::vector<uint8_t> expected = render(gMacDevice, side);
        id<MTLDevice> remote = native_bridge_metal_open("", argv[1], 0x716d746c, onMissing);
        if (!remote) {std::printf("FAIL no remote device\n"); return 1;}
        qemu_metal_complete_frontend((__bridge void *)remote);
        qemu_metal_add_libraries(object_getClass(remote));
        answerMacQueries(remote);
        std::vector<uint8_t> actual = render(remote, side);
        if (expected.empty() || actual.empty()) {std::printf("FAIL nothing rendered (%s)\n", expected.empty() ? "Mac" : "remote"); return 1;}
        save(expected, side, [@(argv[1]) stringByAppendingPathComponent:@"check-mac.png"].UTF8String);
        save(actual, side, [@(argv[1]) stringByAppendingPathComponent:@"check-remote.png"].UTF8String);
        size_t differ = 0, blank = 0, worst = 0;
        for (size_t i = 0; i < expected.size(); i += 4) {
            size_t most = 0;
            for (int c = 0; c < 4; c++) most = std::max<size_t>(most, (size_t)std::abs(expected[i + c] - actual[i + c]));
            if (most > 8) differ++;
            worst = std::max(worst, most);
            if (!actual[i + 3]) blank++;
        }
        // A kernel from Metal source (QemuMetalLibraries.mm compiles it on the host), as iPadOS's Core Image writes one for a filter graph.
        {
            NSError *error = nil;
            id<MTLLibrary> library = [remote newLibraryWithSource:@"kernel void fill(device uint *out [[buffer(0)]], uint i [[thread_position_in_grid]])"
                                                                   " { out[i] = i * 3u + SHIFT; }"
                                                          options:[&] {MTLCompileOptions *o = [MTLCompileOptions new]; o.preprocessorMacros = @{@"SHIFT": @"7"}; return o;}()
                                                            error:&error];
            id<MTLFunction> function = [library newFunctionWithName:@"fill"];
            id<MTLComputePipelineState> pipeline = function ? [remote newComputePipelineStateWithFunction:function error:&error] : nil;
            id<MTLBuffer> buffer = [remote newBufferWithLength:256 * 4 options:MTLResourceStorageModeShared];
            id<MTLCommandBuffer> commandBuffer = [[remote newCommandQueue] commandBuffer];
            id<MTLComputeCommandEncoder> encoder = [commandBuffer computeCommandEncoder];
            [encoder setComputePipelineState:pipeline];
            [encoder setBuffer:buffer offset:0 atIndex:0];
            [encoder dispatchThreads:MTLSizeMake(256, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
            [encoder endEncoding];
            [commandBuffer commit];
            [commandBuffer waitUntilCompleted];
            const uint32_t *words = (const uint32_t *)buffer.contents;
            bool right = pipeline != nil;
            for (uint32_t i = 0; right && i < 256; i++) right = words[i] == i * 3 + 7;
            if (!right) {std::printf("FAIL the kernel from source: %s\n", error.localizedDescription.UTF8String ?: "wrong values"); return 1;}
        }
        // Textures filled from memory that ends with the last row's pixels, before a page that cannot be read: plain, and in blocks. What comes
        // back is what went in, and the bytes between the rows stay the caller's.
        for (const auto &[format, width, height, row, rowBytes, rows] : std::initializer_list<std::array<NSUInteger, 6>>{
                 {MTLPixelFormatRG8Unorm, 10, 240, 32, 20, 240}, {MTLPixelFormatASTC_4x4_LDR, 16, 16, 80, 64, 4}, {MTLPixelFormatBGRA8Unorm, 64, 3, 256, 256, 3}}) {
            const size_t page = (size_t)getpagesize(), length = row * (rows - 1) + rowBytes;
            uint8_t *memory = (uint8_t *)mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), *at = memory + page - length;
            mprotect(memory + page, page, PROT_NONE);
            for (size_t i = 0; i < length; i++) at[i] = (uint8_t)(i * 7 + i / 251);
            const std::vector<uint8_t> sent(at, at + length);
            MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:(MTLPixelFormat)format width:width height:height mipmapped:NO];
            d.storageMode = MTLStorageModeShared;
            id<MTLTexture> texture = [remote newTextureWithDescriptor:d];
            [texture replaceRegion:MTLRegionMake2D(0, 0, width, height) mipmapLevel:0 withBytes:at bytesPerRow:row];
            memset(at, 0xa5, length);
            [texture getBytes:at bytesPerRow:row fromRegion:MTLRegionMake2D(0, 0, width, height) mipmapLevel:0];
            bool right = texture != nil;
            for (size_t i = 0; right && i < length; i++) right = at[i] == (i % row < rowBytes ? sent[i] : 0xa5);
            munmap(memory, 2 * page);
            if (!right) {std::printf("FAIL the bytes of a texture of format %lu\n", (unsigned long)format); return 1;}
        }
        // The copies with options, there and back: colours, then the depth and the stencil of one texture, each by its option.
        for (const auto &[format, option, pixel] : std::initializer_list<std::array<NSUInteger, 3>>{
                 {MTLPixelFormatBGRA8Unorm, MTLBlitOptionNone, 4}, {MTLPixelFormatDepth32Float_Stencil8, MTLBlitOptionDepthFromDepthStencil, 4},
                 {MTLPixelFormatDepth32Float_Stencil8, MTLBlitOptionStencilFromDepthStencil, 1}}) {
            const NSUInteger wide = 64, high = 32, row = 256, length = row * high;
            MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:(MTLPixelFormat)format width:wide height:high mipmapped:NO];
            d.storageMode = MTLStorageModePrivate;
            d.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
            id<MTLTexture> texture = [remote newTextureWithDescriptor:d];
            id<MTLBuffer> there = [remote newBufferWithLength:length options:MTLResourceStorageModeShared], back = [remote newBufferWithLength:length options:MTLResourceStorageModeShared];
            for (NSUInteger i = 0; there && i < length / 4; i++) {
                const float depth = (float)i / (float)length;
                if (option == MTLBlitOptionDepthFromDepthStencil) ((float *)there.contents)[i] = depth;
                else ((uint32_t *)there.contents)[i] = (uint32_t)i * 2654435761u;
            }
            id<MTLCommandBuffer> commandBuffer = [[remote newCommandQueue] commandBuffer];
            id<MTLBlitCommandEncoder> blit = [commandBuffer blitCommandEncoder];
            [blit copyFromBuffer:there sourceOffset:0 sourceBytesPerRow:row sourceBytesPerImage:length sourceSize:MTLSizeMake(wide, high, 1) toTexture:texture
                destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0, 0, 0) options:(MTLBlitOption)option];
            [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(wide, high, 1) toBuffer:back
                destinationOffset:0 destinationBytesPerRow:row destinationBytesPerImage:length options:(MTLBlitOption)option];
            [blit endEncoding];
            [commandBuffer commit];
            [commandBuffer waitUntilCompleted];
            bool right = texture && there && back && commandBuffer.status == MTLCommandBufferStatusCompleted;
            for (NSUInteger y = 0; right && y < high; y++) right = !memcmp((char *)there.contents + y * row, (char *)back.contents + y * row, wide * pixel);
            if (!right) {std::printf("FAIL a copy with options %lu, format %lu\n", (unsigned long)option, (unsigned long)format); return 1;}
        }
        // A texture of one channel read as white with that alpha: by the swizzle of its descriptor, on the device, in a heap and over a buffer, and
        // by that of a view. PPSSPP's text is such a texture.
        {
            NSError *error = nil;
            id<MTLLibrary> library = [remote newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; kernel void see(texture2d<float> t [[texture(0)]],"
                                                                   " device float4 *out [[buffer(0)]], uint i [[thread_position_in_grid]]) { out[i] = t.read(uint2(i, 0)); }"
                                                          options:nil error:&error];
            id<MTLFunction> function = [library newFunctionWithName:@"see"];
            id<MTLComputePipelineState> pipeline = function ? [remote newComputePipelineStateWithFunction:function error:&error] : nil;
            const MTLTextureSwizzleChannels white = MTLTextureSwizzleChannelsMake(MTLTextureSwizzleOne, MTLTextureSwizzleOne, MTLTextureSwizzleOne, MTLTextureSwizzleRed);
            MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR8Unorm width:16 height:1 mipmapped:NO];
            d.storageMode = MTLStorageModeShared;
            MTLHeapDescriptor *h = [MTLHeapDescriptor new];
            h.size = 1 << 20;
            h.storageMode = MTLStorageModeShared;
            id<MTLHeap> heap = [remote newHeapWithDescriptor:h];
            id<MTLBuffer> under = [remote newBufferWithLength:4096 options:MTLResourceStorageModeShared], out = [remote newBufferWithLength:256 options:MTLResourceStorageModeShared];
            id<MTLTexture> plain = [remote newTextureWithDescriptor:d];
            d.swizzle = white;
            NSDictionary<NSString *, id<MTLTexture>> *all = @{
                @"device": [remote newTextureWithDescriptor:d], @"heap": [heap newTextureWithDescriptor:d], @"buffer": [under newTextureWithDescriptor:d offset:0 bytesPerRow:256],
                @"view": [plain newTextureViewWithPixelFormat:MTLPixelFormatR8Unorm textureType:MTLTextureType2D levels:NSMakeRange(0, 1) slices:NSMakeRange(0, 1) swizzle:white],
                @"plain": plain};
            uint8_t bytes[16];
            for (unsigned i = 0; i < 16; i++) bytes[i] = (uint8_t)(i * 17);
            for (NSString *name in all) {
                id<MTLTexture> texture = all[name];
                const bool own = texture == plain;
                [([name isEqual:@"view"] ? plain : texture) replaceRegion:MTLRegionMake2D(0, 0, 16, 1) mipmapLevel:0 withBytes:bytes bytesPerRow:16];
                id<MTLCommandBuffer> commandBuffer = [[remote newCommandQueue] commandBuffer];
                id<MTLComputeCommandEncoder> encoder = [commandBuffer computeCommandEncoder];
                [encoder setComputePipelineState:pipeline];
                [encoder setTexture:texture atIndex:0];
                [encoder setBuffer:out offset:0 atIndex:0];
                [encoder dispatchThreads:MTLSizeMake(16, 1, 1) threadsPerThreadgroup:MTLSizeMake(16, 1, 1)];
                [encoder endEncoding];
                [commandBuffer commit];
                [commandBuffer waitUntilCompleted];
                bool right = pipeline && texture.swizzle.alpha == (own ? MTLTextureSwizzleAlpha : MTLTextureSwizzleRed);
                const float *seen = (const float *)out.contents;
                for (unsigned i = 0; right && i < 16; i++, seen += 4) {
                    const float value = bytes[i] / 255.0f;
                    right = own ? fabsf(seen[0] - value) < 0.001f && seen[1] == 0 && seen[3] == 1 : seen[0] == 1 && seen[1] == 1 && seen[2] == 1 && fabsf(seen[3] - value) < 0.001f;
                }
                if (!right) {std::printf("FAIL the swizzle of a texture (%s): %s\n", name.UTF8String, error.localizedDescription.UTF8String ?: "wrong values"); return 1;}
            }
        }
        // A triangle behind the far plane: clipped away, or with the mode Clamp drawn.
        for (const MTLDepthClipMode mode : {MTLDepthClipModeClip, MTLDepthClipModeClamp}) {
            NSError *error = nil;
            id<MTLLibrary> library = [remote newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal; vertex float4 v(uint i [[vertex_id]])"
                                                                   " { return float4(i == 1 ? 3 : -1, i == 2 ? 3 : -1, 1.5, 1); } fragment float4 f() { return 1; }"
                                                          options:nil error:&error];
            MTLRenderPipelineDescriptor *p = [MTLRenderPipelineDescriptor new];
            p.vertexFunction = [library newFunctionWithName:@"v"];
            p.fragmentFunction = [library newFunctionWithName:@"f"];
            p.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
            id<MTLRenderPipelineState> pipeline = library ? [remote newRenderPipelineStateWithDescriptor:p error:&error] : nil;
            MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:16 height:16 mipmapped:NO];
            d.usage = MTLTextureUsageRenderTarget;
            d.storageMode = MTLStorageModeShared;
            id<MTLTexture> target = [remote newTextureWithDescriptor:d];
            MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
            pass.colorAttachments[0].texture = target;
            pass.colorAttachments[0].loadAction = MTLLoadActionClear;
            pass.colorAttachments[0].storeAction = MTLStoreActionStore;
            pass.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 1);
            id<MTLCommandBuffer> commandBuffer = [[remote newCommandQueue] commandBuffer];
            id<MTLRenderCommandEncoder> encoder = [commandBuffer renderCommandEncoderWithDescriptor:pass];
            [encoder setRenderPipelineState:pipeline];
            [encoder setDepthClipMode:mode];
            [encoder drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
            [encoder endEncoding];
            [commandBuffer commit];
            [commandBuffer waitUntilCompleted];
            uint32_t middle = 0;
            [target getBytes:&middle bytesPerRow:4 fromRegion:MTLRegionMake2D(8, 8, 1, 1) mipmapLevel:0];
            if (!pipeline || middle != (mode == MTLDepthClipModeClamp ? 0xffffffffu : 0xff000000u)) {
                std::printf("FAIL depth clip mode %lu: %08x %s\n", (unsigned long)mode, middle, error.localizedDescription.UTF8String ?: "");
                return 1;
            }
        }
        // A query this Mac's device does not answer is refused as unknown, and the host keeps serving.
        uint64_t unknown = 0;
        // The table of limits (QemuMetalGaps.mm) against the Mac device's own, up to the entries newer than the target.
        {
            const SEL limits = sel_registerName("limits");
            const auto table = [&](id device) {return ((const uint32_t *(*)(id, SEL))objc_msgSend)(device, limits);};
            const uint32_t *mac = [gMacDevice respondsToSelector:limits] ? table(gMacDevice) : nullptr, *ours = table(remote);
            for (unsigned i = 0; mac && i < 64; i++)
                if (i != 0x74 / 4 && mac[i] != ours[i]) {std::printf("FAIL limit %u: Mac %u, remote %u\n", i, mac[i], ours[i]); return 1;}
        }
        if (qemu_metal_answer("noSuchDeviceQuery", &unknown)) {std::printf("FAIL an unknown query was answered\n"); return 1;}
        if (!qemu_metal_answer("maxThreadgroupMemoryLength", &unknown) || !unknown) {
            std::printf("FAIL the host stopped answering after an unknown query\n");
            return 1;
        }
        char status[512];
        native_bridge_metal_status(status, sizeof status);
        std::printf("frontend: %s\n", status);
        std::printf("%zu of %zu pixels differ by more than 8 (largest %zu); %zu blank\n", differ, expected.size() / 4, worst, blank);
        // Rendering on two devices may round differently; a few edge pixels may differ.
        if (differ > expected.size() / 4 / 100 || blank == expected.size() / 4) {std::printf("FAIL the pictures disagree\n"); return 1;}
        std::printf("PASS: this Mac's CARenderer drew the same picture on %s\n", remote.name.UTF8String);
        return 0;
    }
}
