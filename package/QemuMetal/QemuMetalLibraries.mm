// SPDX-License-Identifier: BSD-2-Clause-Patent
// The libraries NativeMetal's frontend does not make, over QemuMetalRemote.cpp; Core Image needs each to draw anything (the symbols of
// the icons iconservicesagent renders):
//   - libraries compiled from Metal source (newLibraryWithSource:…): Core Image writes a kernel for each filter graph its archives lack,
//     and on the target's GPU family it compiles that source. The base class's own compiler makes a library the frontend refuses to make
//     a pipeline from ("foreign function"), and the command buffer stays empty. The source goes to the Mac (QM_SOURCE_LIBRARY);
//   - function stitching (newLibraryWithStitchedDescriptor:…), which Core Image uses where the GPU family has it. The graph goes to the Mac
//     whole (QM_STITCHED_LIBRARY), where Metal stitches it from the same functions;
//   - externFunctionNames, by which Core Image finds a kernel's own library, and Metal's own error for a name a library has not, on which
//     it goes on to the next library.
// Each library that comes back is the frontend's own NBLibrary.
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <algorithm>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <unistd.h>
#include "NativeMetalObjects.h"
#include "QemuMetalWire.h"

extern "C" {
uint64_t qemu_metal_function_handle(const void *function);
void *qemu_metal_stitched_library(const void *payload, size_t bytes);
void *qemu_metal_source_library(const void *source, size_t length, const QMSource *options, const void *macros, size_t macroBytes);
long qemu_metal_extern_names(const void *library, char *out, size_t size);
void qemu_metal_add_libraries(Class device);
void qemu_metal_set_resolves(const struct QemuMetalResolve *resolves);
void *qemu_metal_planar_texture(void *surface, QMPlanar *request);
bool qemu_metal_set_sampler_lod(void *encoder, uint32_t stage, void *sampler, uint32_t index, float lodMin, float lodMax);
void qemu_metal_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
}

namespace {
NSError *failure(NSString *why) {
    qemu_metal_log("library refused: %s", why.UTF8String);
    return [NSError errorWithDomain:MTLLibraryErrorDomain code:MTLLibraryErrorCompileFailure userInfo:@{NSLocalizedDescriptionKey: why}];
}
void *handleOf(id object) {
    return object ? ((void *(*)(id, SEL))objc_msgSend)(object, sel_registerName("handle")) : nullptr;
}
struct Payload {
    std::vector<unsigned char> bytes;
    void word(uint64_t value) {append(&value, 8);}
    void append(const void *data, size_t n) {
        bytes.insert(bytes.end(), (const unsigned char *)data, (const unsigned char *)data + n);
        bytes.resize((bytes.size() + 7) / 8 * 8);
    }
    void text(NSString *value) {
        const char *s = value.UTF8String ?: "";
        append(s, strlen(s) + 1);
    }
};

// An attribute or an input node: its class and every integer property the class declares.
void object(id value, bool attribute, Payload &out) {
    std::vector<std::pair<std::string, uint64_t>> properties;
    for (Class cls = object_getClass(value); cls && cls != [NSObject class]; cls = class_getSuperclass(cls)) {
        unsigned count = 0;
        objc_property_t *declared = class_copyPropertyList(cls, &count);
        for (unsigned i = 0; i < count; i++) {
            const char *attributes = property_getAttributes(declared[i]);
            if (!strcmp(property_getName(declared[i]), "hash")) continue;
            if (!attributes || attributes[0] != 'T' || !strchr("cCsSiIlLqQB", attributes[1])) continue;
            NSNumber *number = [value valueForKey:@(property_getName(declared[i]))];
            properties.push_back({property_getName(declared[i]), number.unsignedLongLongValue});
        }
        free(declared);
    }
    const char *name = object_getClassName(value);
    const QMStitchObject header = {strlen(name) + 1, properties.size(), attribute};
    out.append(&header, sizeof header);
    out.append(name, header.classBytes);
    for (const auto &property : properties) {
        const QMStitchProperty fields = {property.first.size() + 1, property.second};
        out.append(&fields, sizeof fields);
        out.append(property.first.c_str(), fields.nameBytes);
    }
}
// The request for a descriptor, or nil with the reason.
NSString *request(MTLStitchedLibraryDescriptor *descriptor, Payload &out) {
    Class functionClass = objc_getClass("NBFunction");
    const SEL earlyReturn = sel_registerName("isEarlyReturn");
    const QMStitched header = {descriptor.functions.count, descriptor.functionGraphs.count};
    out.append(&header, sizeof header);
    for (id function in descriptor.functions) {
        if (![function isKindOfClass:functionClass]) return @"a function of another device";
        out.word(qemu_metal_function_handle(handleOf(function)));
    }
    for (MTLFunctionStitchingGraph *graph in descriptor.functionGraphs) {
        // Every function node the graph reaches, its own list first, each once.
        std::vector<MTLFunctionStitchingFunctionNode *> nodes;
        std::unordered_map<void *, uint64_t> index;
        auto add = [&](MTLFunctionStitchingFunctionNode *node) {
            if (node && !index.count((__bridge void *)node)) {index[(__bridge void *)node] = nodes.size(); nodes.push_back(node);}
        };
        for (MTLFunctionStitchingFunctionNode *node in graph.nodes) add(node);
        const size_t listed = nodes.size();
        add(graph.outputNode);
        for (size_t i = 0; i < nodes.size(); i++) {
            for (id argument in nodes[i].arguments)
                if ([argument isKindOfClass:[MTLFunctionStitchingFunctionNode class]]) add(argument);
            for (MTLFunctionStitchingFunctionNode *dependency in nodes[i].controlDependencies) add(dependency);
        }
        std::vector<id> objects;
        for (id attribute in graph.attributes) objects.push_back(attribute);
        const size_t attributes = objects.size();
        std::unordered_map<void *, uint64_t> objectIndex;
        for (MTLFunctionStitchingFunctionNode *node : nodes)
            for (id argument in node.arguments) {
                if ([argument isMemberOfClass:[MTLFunctionStitchingInputNode class]] || [argument isKindOfClass:[MTLFunctionStitchingFunctionNode class]] ||
                    objectIndex.count((__bridge void *)argument)) continue;
                objectIndex[(__bridge void *)argument] = objects.size();
                objects.push_back(argument);
            }
        const QMStitchGraph header = {strlen(graph.functionName.UTF8String ?: "") + 1, nodes.size(),
                                      graph.outputNode ? index[(__bridge void *)graph.outputNode] : QM_NONE, objects.size(),
                                      [graph isKindOfClass:objc_getClass("MTLFunctionStitchingGraphSPI")]};
        out.append(&header, sizeof header);
        out.text(graph.functionName);
        for (size_t i = 0; i < objects.size(); i++) object(objects[i], i < attributes, out);
        for (size_t i = 0; i < nodes.size(); i++) {
            MTLFunctionStitchingFunctionNode *node = nodes[i];
            const QMStitchNode fields = {strlen(node.name.UTF8String ?: "") + 1, node.arguments.count, node.controlDependencies.count, i < listed,
                                         [node respondsToSelector:earlyReturn] && ((BOOL (*)(id, SEL))objc_msgSend)(node, earlyReturn)};
            out.append(&fields, sizeof fields);
            out.text(node.name);
            for (id argument in node.arguments) {
                if (objectIndex.count((__bridge void *)argument))
                    out.word(QM_STITCH_OBJECT | objectIndex[(__bridge void *)argument]);
                else if ([argument isKindOfClass:[MTLFunctionStitchingInputNode class]])
                    out.word(QM_STITCH_INPUT | [(MTLFunctionStitchingInputNode *)argument argumentIndex]);
                else if ([argument isKindOfClass:[MTLFunctionStitchingFunctionNode class]])
                    out.word(index[(__bridge void *)argument]);
                else
                    return [NSString stringWithFormat:@"a stitching node of class %@", [argument class]];
            }
            for (MTLFunctionStitchingFunctionNode *dependency in node.controlDependencies) out.word(index[(__bridge void *)dependency]);
        }
    }
    return nil;
}

// The selectors here are of Metal's new… family: the caller owns what they return (ns_returns_retained), and so does whoever calls the
// frontend's own new… methods below.
#define RETAINED __attribute__((ns_returns_retained))
// The frontend's library over a handle of the bridge's.
RETAINED id libraryOver(void *handle) {
    id library = [objc_getClass("NBLibrary") new];
    ((void (*)(id, SEL, void *))objc_msgSend)(library, sel_registerName("setHandle:"), handle);
    return library;
}
RETAINED id stitched(id self, SEL, MTLStitchedLibraryDescriptor *descriptor, NSError **error) {
    (void)self;
    Payload payload;
    if (NSString *why = descriptor ? request(descriptor, payload) : @"no descriptor") {
        if (error) *error = failure(why);
        return nil;
    }
    void *handle = qemu_metal_stitched_library(payload.bytes.data(), payload.bytes.size());
    if (!handle) {
        if (error) *error = failure([NSString stringWithFormat:@"stitching: %s", nmb_last_error()]);
        return nil;
    }
    if (error) *error = nil;
    return libraryOver(handle);
}
// Core Image's own entry (…SPI:), and the ones that also take an archive for the result: the same graphs.
RETAINED id stitchedInto(id self, SEL selector, MTLStitchedLibraryDescriptor *descriptor, id, NSError **error) {
    return stitched(self, selector, descriptor, error);
}
RETAINED id compiled(id self, SEL, NSString *source, MTLCompileOptions *options, NSError **error) {
    (void)self;
    const char *text = source.UTF8String;
    if (!text) {
        if (error) *error = failure(@"no source");
        return nil;
    }
    QMSource fields = {0, strlen(text), options ? (uint64_t)options.fastMathEnabled : 1, options ? (uint64_t)options.languageVersion : 0, 0};
    std::string macros;
    for (NSString *name in options.preprocessorMacros) {
        id value = options.preprocessorMacros[name];
        macros += std::string(name.UTF8String ?: "") + "=" + ([value respondsToSelector:@selector(stringValue)] ? [value stringValue] : [value description]).UTF8String;
        macros += '\0';
        fields.macros++;
    }
    void *handle = qemu_metal_source_library(text, fields.length, &fields, macros.data(), macros.size());
    if (!handle) {
        if (error) *error = failure([NSString stringWithFormat:@"source: %s", nmb_last_error()]);
        return nil;
    }
    if (error) *error = nil;
    return libraryOver(handle);
}
void compiledLater(id self, SEL, NSString *source, MTLCompileOptions *options, void (^handler)(id<MTLLibrary>, NSError *)) {
    NSError *error = nil;
    id library = compiled(self, nullptr, source, options, &error);
    if (handler) handler(library, error);
}
void stitchedLater(id self, SEL, MTLStitchedLibraryDescriptor *descriptor, void (^handler)(id<MTLLibrary>, NSError *)) {
    NSError *error = nil;
    id library = stitched(self, nullptr, descriptor, &error);
    if (handler) handler(library, error);
}
// A name the library has not is Metal's MTLLibraryErrorFunctionNotFound, with Metal's text: Core Image looks a kernel up in its stdlib
// first and goes on to the kernel's own library only after that error; the frontend's own error stops it.
IMP gSpecialized, gDescribed;
NSError *notFound(NSError *error) {
    const char *why = nmb_last_error();
    if (!why || !strstr(why, "was not found in the library")) return error;
    return [NSError errorWithDomain:MTLLibraryErrorDomain code:MTLLibraryErrorFunctionNotFound userInfo:@{NSLocalizedDescriptionKey: @(why)}];
}
using Specialized = RETAINED id (*)(id, SEL, NSString *, id, NSError **);
using Described = RETAINED id (*)(id, SEL, id, NSError **);
RETAINED id specialized(id self, SEL selector, NSString *name, id values, NSError **error) {
    NSError *local = nil;
    id function = ((Specialized)gSpecialized)(self, selector, name, values, &local);
    if (error) *error = function ? nil : notFound(local);
    return function;
}
RETAINED id described(id self, SEL selector, id descriptor, NSError **error) {
    NSError *local = nil;
    id function = ((Described)gDescribed)(self, selector, descriptor, &local);
    if (error) *error = function ? nil : notFound(local);
    return function;
}
// A pipeline the frontend refuses leaves only an error with its caller, which the OS drops: the log names it.
using Pipeline = RETAINED id (*)(id, SEL, id, NSUInteger, void **, NSError **);
Pipeline gPipeline[3];
template <int N> RETAINED id pipeline(id self, SEL selector, id source, NSUInteger options, void **reflection, NSError **error) {
    NSError *local = nil;
    id state = gPipeline[N](self, selector, source, options, reflection, &local);
    if (!state) qemu_metal_log("pipeline refused (%s): %s", [[source description] substringToIndex:MIN([source description].length, 400u)].UTF8String,
                               local.localizedDescription.UTF8String ?: "no error");
    if (error) *error = local;
    return state;
}
// The asynchronous forms, which RenderBox (SwiftUI's renderer) uses: made at once, and handed over on a queue as Metal does.
void deliver(dispatch_block_t block) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), block);
}
using Made = void (^)(id, NSError *);
using MadeReflected = void (^)(id, id, NSError *);
template <int N> void pipelineLater(id self, SEL selector, id source, Made handler) {
    NSError *error = nil;
    id state = pipeline<N>(self, selector, source, 0, nullptr, &error);
    if (handler) deliver(^{handler(state, error);});
}
template <int N> void pipelineReflectedLater(id self, SEL selector, id source, NSUInteger options, MadeReflected handler) {
    NSError *error = nil;
    id state = pipeline<N>(self, selector, source, options, nullptr, &error);
    if (handler) deliver(^{handler(state, nil, error);});
}
// A pipeline cache file of the process's own (RenderBox keeps one): none here, as on the first start of a device. The base class's own
// implementation reads fields the frontend's device does not fill.
RETAINED id noPipelineLibrary(id self, SEL, id, NSError **error) {
    (void)self;
    if (error) *error = [NSError errorWithDomain:MTLLibraryErrorDomain code:MTLLibraryErrorFileNotFound userInfo:@{NSLocalizedDescriptionKey: @"no pipeline library"}];
    return nil;
}
template <int N> void watch(Class device, SEL selector) {
    Method method = class_getInstanceMethod(device, selector);
    if (method && !gPipeline[N]) gPipeline[N] = (Pipeline)method_setImplementation(method, (IMP)pipeline<N>);
}
// Multisample resolves: the frontend's pass drops the resolve textures, so they are handed to the bridge beside it. An IOSurface behind one
// is copied back after the command buffer as those of the attachments are (the frontend's own list).
IMP gRender;
id renderEncoder(id self, SEL selector, MTLRenderPassDescriptor *pass) {
    QemuMetalResolve resolves[10] = {};
    bool any = false;
    Class textureClass = objc_getClass("NBTexture");
    for (unsigned i = 0; i < 10; i++) {
        MTLRenderPassAttachmentDescriptor *a = i < 8 ? pass.colorAttachments[i] : i == 8 ? (MTLRenderPassAttachmentDescriptor *)pass.depthAttachment : pass.stencilAttachment;
        id texture = a.resolveTexture;
        if (!a.texture || ![texture isKindOfClass:textureClass]) continue;
        any = true;
        resolves[i] = {handleOf(texture), a.resolveLevel, a.resolveSlice, a.resolveDepthPlane};
        for (const char *list : {"_resourceOwners", "_surfaces"}) {
            Ivar ivar = class_getInstanceVariable(object_getClass(self), list);
            id held = ivar ? object_getIvar(self, ivar) : nil;
            if (strcmp(list, "_surfaces") || ((id (*)(id, SEL))objc_msgSend)(texture, sel_registerName("surface"))) [held addObject:texture];
        }
    }
    if (any) qemu_metal_set_resolves(resolves);
    id encoder = ((id (*)(id, SEL, id))gRender)(self, selector, pass);
    if (any) qemu_metal_set_resolves(nullptr);
    return encoder;
}
// Surfaces of several planes, which the frontend refuses. A plane by itself (video: a format of one plane) is a texture over the surface's
// memory at that plane; Metal's formats of several planes take the whole surface (QM_PLANAR_TEXTURE).
// The planes of one surface share its memory in the window: with a copy each, the copy back after drawing into one plane would bring old
// contents of the other along.
id<MTLBuffer> surfaceMemory(id device, IOSurfaceRef surface, void *base, size_t bytes) {
    static std::mutex lock;
    static NSMapTable<NSString *, id<MTLBuffer>> *known;
    std::lock_guard<std::mutex> guard(lock);
    if (!known) known = [NSMapTable strongToWeakObjectsMapTable];
    NSString *key = [NSString stringWithFormat:@"%u %p %zu", IOSurfaceGetID(surface), base, bytes];
    if (id<MTLBuffer> memory = [known objectForKey:key]) return memory;
    CFRetain(surface);
    id<MTLBuffer> memory = [(id<MTLDevice>)device newBufferWithBytesNoCopy:base length:bytes options:MTLResourceStorageModeShared
                                                               deallocator:^(void *, NSUInteger) {CFRelease(surface);}];
    if (!memory) {CFRelease(surface); return nil;}
    if (known.count >= 256)
        for (NSString *old in known.keyEnumerator.allObjects) if (![known objectForKey:old]) [known removeObjectForKey:old];
    [known setObject:memory forKey:key];
    return memory;
}
IMP gSurface;
RETAINED id surfaceTexture(id self, SEL selector, MTLTextureDescriptor *d, IOSurfaceRef surface, NSUInteger plane) {
    using Original = RETAINED id (*)(id, SEL, id, IOSurfaceRef, NSUInteger);
    const size_t planes = surface ? IOSurfaceGetPlaneCount(surface) : 0;
    if (!planes) {
        id texture = ((Original)gSurface)(self, selector, d, surface, plane);
        if (!texture && surface && d) {
            static unsigned told;
            if (told++ < 40) qemu_metal_log("surface refused: %08x %zux%zu row %zu bytes %zu at %p for format %lu %lux%lu usage %lu type %lu: %s",
                                            (unsigned)IOSurfaceGetPixelFormat(surface), IOSurfaceGetWidth(surface), IOSurfaceGetHeight(surface),
                                            IOSurfaceGetBytesPerRow(surface), IOSurfaceGetAllocSize(surface), IOSurfaceGetBaseAddress(surface),
                                            (unsigned long)d.pixelFormat, (unsigned long)d.width, (unsigned long)d.height, (unsigned long)d.usage,
                                            (unsigned long)d.textureType, nmb_last_error());
        }
        return texture;
    }
    const size_t page = (size_t)getpagesize();
    auto *base = (unsigned char *)IOSurfaceGetBaseAddress(surface);
    size_t end = IOSurfaceGetAllocSize(surface);
    for (size_t i = 0; i < planes; i++)
        end = std::max(end, (size_t)((unsigned char *)IOSurfaceGetBaseAddressOfPlane(surface, i) - base) + IOSurfaceGetBytesPerRowOfPlane(surface, i) * IOSurfaceGetHeightOfPlane(surface, i));
    const size_t bytes = (end + page - 1) & ~(page - 1);
    if (!d || plane >= planes || planes > 4 || !base || ((uintptr_t)base & (page - 1))) {
        qemu_metal_log("surface refused: plane %lu of %zu at %p", (unsigned long)plane, planes, base);
        return nil;
    }
    id<MTLBuffer> memory = surfaceMemory(self, surface, base, bytes);
    if (!memory) return nil;
    auto planeOffset = [&](size_t i) {return (size_t)((unsigned char *)IOSurfaceGetBaseAddressOfPlane(surface, i) - base);};
    id texture = nil;
    // 552 to 555 are ten-bit XR formats in one plane; 550 and 551 are the same colour with alpha in a second plane, WebKit's layers.
    if (d.pixelFormat < 500 || (d.pixelFormat >= 552 && d.pixelFormat <= 555)) {
        texture = [memory newTextureWithDescriptor:d offset:planeOffset(plane) bytesPerRow:IOSurfaceGetBytesPerRowOfPlane(surface, plane)];
        if (!texture)
            qemu_metal_log("surface refused: plane %lu of %08x, format %lu %lux%lu row %zu: %s", (unsigned long)plane, (unsigned)IOSurfaceGetPixelFormat(surface),
                           (unsigned long)d.pixelFormat, (unsigned long)d.width, (unsigned long)d.height, IOSurfaceGetBytesPerRowOfPlane(surface, plane),
                           nmb_last_error());
    } else {
        QMPlanar request = {};
        request.descriptor = {(uint64_t)d.textureType, (uint64_t)d.pixelFormat, d.width, d.height, d.depth, d.mipmapLevelCount, d.sampleCount,
                              d.arrayLength, (uint64_t)d.usage, (uint64_t)d.resourceOptions, 0};
        request.pixelFormat = IOSurfaceGetPixelFormat(surface);
        request.count = planes;
        for (size_t i = 0; i < planes; i++)
            request.planes[i] = {planeOffset(i), IOSurfaceGetBytesPerRowOfPlane(surface, i), IOSurfaceGetWidthOfPlane(surface, i),
                                 IOSurfaceGetHeightOfPlane(surface, i), IOSurfaceGetBytesPerElementOfPlane(surface, i)};
        NmbTexture *handle = static_cast<NmbTexture *>(qemu_metal_planar_texture(handleOf(memory), &request));
        if (!handle) {
            qemu_metal_log("surface refused: format %lu over %zu planes: %s", (unsigned long)d.pixelFormat, planes, nmb_last_error());
            return nil;
        }
        texture = [objc_getClass("NBTexture") new];
        ((void (*)(id, SEL, void *))objc_msgSend)(texture, sel_registerName("setHandle:"), handle);
        NmbTextureDescriptor made = {};
        nmb_texture_describe(handle, &made);
        ((void (*)(id, SEL, NmbTextureDescriptor))objc_msgSend)(texture, sel_registerName("setDescriptor:"), made);
        ((void (*)(id, SEL, id))objc_msgSend)(texture, sel_registerName("setBuffer:"), memory);
    }
    if (texture) ((void (*)(id, SEL, const void *))objc_msgSend)(texture, sel_registerName("setSurface:"), CFRetain(surface));
    return texture;
}
// Samplers with a range of levels of their own, which the frontend lacks. The plain form goes first: it checks the object.
template <int stage> void samplerLod(id self, SEL, id sampler, float lodMin, float lodMax, NSUInteger index) {
    static const SEL plain[] = {@selector(setSamplerState:atIndex:), @selector(setVertexSamplerState:atIndex:), @selector(setFragmentSamplerState:atIndex:)};
    ((void (*)(id, SEL, id, NSUInteger))objc_msgSend)(self, plain[stage], sampler, index);
    if (sampler && [sampler isKindOfClass:objc_getClass("NBSampler")])
        qemu_metal_set_sampler_lod(handleOf(self), stage, handleOf(sampler), (uint32_t)index, lodMin, lodMax);
}
// A CAMetalLayer's drawable (PencilKit's ink while the pen is down). Its surface has the picture once the command buffer is complete: the
// copy out of the window runs before the handlers do.
void presentDrawable(id self, SEL, id<MTLDrawable> drawable) {
    if (drawable) [(id<MTLCommandBuffer>)self addCompletedHandler:^(id<MTLCommandBuffer>) {[drawable present];}];
}
void presentDrawableAt(id self, SEL, id<MTLDrawable> drawable, CFTimeInterval time) {
    if (drawable) [(id<MTLCommandBuffer>)self addCompletedHandler:^(id<MTLCommandBuffer>) {[drawable presentAtTime:time];}];
}
void presentDrawableAfter(id self, SEL, id<MTLDrawable> drawable, CFTimeInterval duration) {
    if (drawable) [(id<MTLCommandBuffer>)self addCompletedHandler:^(id<MTLCommandBuffer>) {[drawable presentAfterMinimumDuration:duration];}];
}
NSArray<NSString *> *externNames(id self, SEL) {
    std::vector<char> text(1 << 16);
    const long count = qemu_metal_extern_names(handleOf(self), text.data(), text.size());
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (size_t at = 0; count > 0 && (long)names.count < count && at < text.size() && text[at];) {
        NSString *name = [NSString stringWithUTF8String:text.data() + at];
        at += strlen(text.data() + at) + 1;
        if (name) [names addObject:name];
    }
    return names;
}
}

extern "C" void qemu_metal_add_libraries(Class device) {
    class_addMethod(device, @selector(newLibraryWithStitchedDescriptor:error:), (IMP)stitched, "@32@0:8@16^@24");
    class_addMethod(device, @selector(newLibraryWithStitchedDescriptor:completionHandler:), (IMP)stitchedLater, "v32@0:8@16@?24");
    class_addMethod(device, sel_registerName("newLibraryWithStitchedDescriptorSPI:error:"), (IMP)stitched, "@32@0:8@16^@24");
    class_addMethod(device, sel_registerName("newLibraryWithStitchedDescriptor:destinationBinaryArchive:error:"), (IMP)stitchedInto, "@40@0:8@16@24^@32");
    class_addMethod(device, sel_registerName("newLibraryWithStitchedDescriptorSPI:destinationBinaryArchive:error:"), (IMP)stitchedInto, "@40@0:8@16@24^@32");
    class_addMethod(device, @selector(newLibraryWithSource:options:error:), (IMP)compiled, "@40@0:8@16@24^@32");
    class_addMethod(device, @selector(newLibraryWithSource:options:completionHandler:), (IMP)compiledLater, "v40@0:8@16@24@?32");
    watch<0>(device, @selector(newComputePipelineStateWithFunction:options:reflection:error:));
    watch<1>(device, @selector(newComputePipelineStateWithDescriptor:options:reflection:error:));
    watch<2>(device, @selector(newRenderPipelineStateWithDescriptor:options:reflection:error:));
    class_addMethod(device, sel_registerName("newPipelineLibraryWithFilePath:error:"), (IMP)noPipelineLibrary, "@32@0:8@16^@24");
    class_addMethod(device, @selector(newComputePipelineStateWithFunction:completionHandler:), (IMP)pipelineLater<0>, "v32@0:8@16@?24");
    class_addMethod(device, @selector(newComputePipelineStateWithFunction:options:completionHandler:), (IMP)pipelineReflectedLater<0>, "v40@0:8@16Q24@?32");
    class_addMethod(device, @selector(newComputePipelineStateWithDescriptor:options:completionHandler:), (IMP)pipelineReflectedLater<1>, "v40@0:8@16Q24@?32");
    class_addMethod(device, @selector(newRenderPipelineStateWithDescriptor:completionHandler:), (IMP)pipelineLater<2>, "v32@0:8@16@?24");
    class_addMethod(device, @selector(newRenderPipelineStateWithDescriptor:options:completionHandler:), (IMP)pipelineReflectedLater<2>, "v40@0:8@16Q24@?32");
    if (Method over = gSurface ? nullptr : class_getInstanceMethod(device, @selector(newTextureWithDescriptor:iosurface:plane:)))
        gSurface = method_setImplementation(over, (IMP)surfaceTexture);
    if (Method render = gRender ? nullptr : class_getInstanceMethod(objc_getClass("NBCommandBuffer"), @selector(renderCommandEncoderWithDescriptor:)))
        gRender = method_setImplementation(render, (IMP)renderEncoder);
    Class library = objc_getClass("NBLibrary");
    if (!library) return;
    Class buffer = objc_getClass("NBCommandBuffer");
    class_addMethod(buffer, @selector(presentDrawable:), (IMP)presentDrawable, "v24@0:8@16");
    class_addMethod(buffer, @selector(presentDrawable:atTime:), (IMP)presentDrawableAt, "v32@0:8@16d24");
    class_addMethod(buffer, @selector(presentDrawable:afterMinimumDuration:), (IMP)presentDrawableAfter, "v32@0:8@16d24");
    class_addMethod(objc_getClass("NBComputeEncoder"), @selector(setSamplerState:lodMinClamp:lodMaxClamp:atIndex:), (IMP)samplerLod<0>, "v40@0:8@16f24f28Q32");
    class_addMethod(objc_getClass("NBRenderEncoder"), @selector(setVertexSamplerState:lodMinClamp:lodMaxClamp:atIndex:), (IMP)samplerLod<1>, "v40@0:8@16f24f28Q32");
    class_addMethod(objc_getClass("NBRenderEncoder"), @selector(setFragmentSamplerState:lodMinClamp:lodMaxClamp:atIndex:), (IMP)samplerLod<2>, "v40@0:8@16f24f28Q32");
    class_addMethod(library, sel_registerName("externFunctionNames"), (IMP)externNames, "@16@0:8");
    if (!gSpecialized)
        gSpecialized = method_setImplementation(class_getInstanceMethod(library, @selector(newFunctionWithName:constantValues:error:)), (IMP)specialized);
    if (!gDescribed)
        gDescribed = method_setImplementation(class_getInstanceMethod(library, @selector(newFunctionWithDescriptor:error:)), (IMP)described);
}
