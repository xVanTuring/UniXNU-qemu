// SPDX-License-Identifier: BSD-2-Clause-Patent
// Answers for the selectors NativeMetal's frontend lacks. The frontend raises on one (NBObject doesNotRecognizeSelector:), which kills a
// process on the OS's render path: here such a selector is logged once (qemu_metal_log, into the Mac's log) and answered instead, an
// argument-less count or flag by the Mac's device, anything else with zero (nil for an object). The log names each gap so it can be filled
// properly. QemuMetalPlugin.mm installs it on the device and every frontend object, as QemuMetalCheck.mm does on this Mac.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <algorithm>
#include <mutex>
#include <set>
#include <string>
#include <vector>

extern "C" {
bool qemu_metal_answer(const char *selector, uint64_t *value);
void qemu_metal_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
void qemu_metal_answer_gaps(Class cls);
void qemu_metal_trace_base(Class device);
void qemu_metal_give_limits(Class device);
void qemu_metal_watch_crashes(void);
}

namespace {
std::mutex gGapLock;
std::set<std::string> gGaps;
const char *protocolTypes(SEL selector) {
    Protocol *protocols[] = {@protocol(MTLDevice), @protocol(MTLTexture), @protocol(MTLBuffer), @protocol(MTLResource), @protocol(MTLCommandQueue),
                             @protocol(MTLCommandBuffer), @protocol(MTLRenderCommandEncoder), @protocol(MTLBlitCommandEncoder),
                             @protocol(MTLComputeCommandEncoder), @protocol(MTLCommandEncoder), @protocol(MTLLibrary), @protocol(MTLFunction),
                             @protocol(MTLRenderPipelineState), @protocol(MTLComputePipelineState), @protocol(MTLSamplerState),
                             @protocol(MTLDepthStencilState), @protocol(MTLHeap), @protocol(MTLFence), @protocol(MTLEvent), @protocol(MTLSharedEvent)};
    for (Protocol *p : protocols)
        for (BOOL required : {YES, NO}) {
            objc_method_description m = protocol_getMethodDescription(p, selector, required, YES);
            if (m.types) return m.types;
        }
    return nullptr;
}
NSMethodSignature *gapSignature(id self, SEL, SEL selector) {
    if (Method m = class_getInstanceMethod(object_getClass(self), selector)) return [NSMethodSignature signatureWithObjCTypes:method_getTypeEncoding(m)];
    // Apple's SPI: words in, a word out; a feature query (supports…, is…) a flag.
    const char *name = sel_getName(selector);
    bool flag = false;
    for (const char *prefix : {"supports", "is", "are", "has", "should", "requires"})
        flag |= !strncmp(name, prefix, strlen(prefix)) && isupper((unsigned char)name[strlen(prefix)]);
    std::string guess = flag ? "B@:" : "Q@:";
    for (const char *c = name; *c; c++) if (*c == ':') guess += "Q";
    const char *types = protocolTypes(selector);
    return [NSMethodSignature signatureWithObjCTypes:types ?: guess.c_str()];
}
// The target's own _MTLDevice makes what the frontend's device does not override: libraries, functions and pipelines of the base class,
// which the frontend cannot use. Each such method runs as before, under another name, and the log says that it ran and what it returned.
const char kBasePrefix[] = "qemuMetalBase_";
bool baseForward(id self, NSInvocation *invocation) {
    const char *name = sel_getName(invocation.selector);
    SEL original = sel_registerName((std::string(kBasePrefix) + name).c_str());
    if (!class_getInstanceMethod(object_getClass(self), original)) return false;
    invocation.selector = original;
    static unsigned lines;
    const bool told = lines++ < 200;
    if (told) qemu_metal_log("base: %s", name);
    [invocation invoke];
    NSMethodSignature *signature = invocation.methodSignature;
    void *result = nullptr;
    const bool object = signature.methodReturnType[0] == '@' && signature.methodReturnLength == sizeof result;
    if (object) [invocation getReturnValue:&result];
    if (told) qemu_metal_log("base: %s -> %s", name, !object ? "(no object)" : result ? object_getClassName((__bridge id)result) : "nil");
    return true;
}
void gapForward(id self, SEL, NSInvocation *invocation) {
    if (baseForward(self, invocation)) return;
    const char *name = sel_getName(invocation.selector);
    NSMethodSignature *signature = invocation.methodSignature;
    const NSUInteger length = signature.methodReturnLength;
    uint64_t answer = 0;
    // Only the device's own counts are the Mac device's to answer. A feature flag the device lacks stays NO: the ones the frontend
    // implements are answered already (QemuMetalRemote.cpp kFlags), and a YES here sends the OS to objects it does not make (function
    // pointers, tile shaders).
    const bool asked = [self conformsToProtocol:@protocol(MTLDevice)] && !strchr(name, ':') && length && length <= 8 &&
                       strchr("QqIiLl", signature.methodReturnType[0]) && qemu_metal_answer(name, &answer);
    bool first;
    {
        std::lock_guard<std::mutex> lock(gGapLock);
        first = gGaps.insert(std::string(class_getName(object_getClass(self))) + " " + name).second;
    }
    if (first) qemu_metal_log("gap: %s %s answered %s%llu", class_getName(object_getClass(self)), name, asked ? "by the Mac: " : "zero: ",
                              (unsigned long long)answer);
    if (!length) return;
    std::vector<uint8_t> value(length);
    if (asked) memcpy(value.data(), &answer, std::min<size_t>(length, 8));
    [invocation setReturnValue:value.data()];
}
}

extern "C" void qemu_metal_answer_gaps(Class cls) {
    class_addMethod(cls, @selector(methodSignatureForSelector:), (IMP)gapSignature, "@24@0:8:16");
    class_addMethod(cls, @selector(forwardInvocation:), (IMP)gapForward, "v24@0:8@16");
}

// The table behind -[_MTLDevice limits], which the base class leaves empty for the frontend's device and frameworks read directly (Photos took
// a largest texture of 0 x 0 from it). Every entry has a query of its own in Apple's SPI, in this order, one 32-bit word each; the Mac's
// device answers them. -[_MTLDevice maxTextureWidth2D] and the like read the same table.
namespace {
const char *const kLimits[] = {
    "maxFramebufferStorageBits", "linearTextureArrayAlignmentBytes", "linearTextureArrayAlignmentSlice", "maxTileBuffers", "maxTileTextures",
    "maxTileSamplers", "maxTileInlineDataSize", "minTilePixels", "maxColorAttachments", "maxVertexAttributes", "maxVertexBuffers",
    "maxVertexTextures", "maxVertexSamplers", "maxVertexInlineDataSize", "maxInterpolants", "maxFragmentBuffers", "maxFragmentTextures",
    "maxFragmentSamplers", "maxFragmentInlineDataSize", "maxComputeBuffers", "maxComputeTextures", "maxComputeSamplers",
    "maxComputeInlineDataSize", "maxComputeLocalMemorySizes", "maxTotalComputeThreadsPerThreadgroup", "maxComputeThreadgroupMemory",
    nullptr /* maxLineWidth */, nullptr /* maxPointSize */, "maxVisibilityQueryOffset", nullptr, "minConstantBufferAlignmentBytes",
    "minBufferNoCopyAlignmentBytes", "maxTextureWidth1D", "maxTextureWidth2D", "maxTextureHeight2D", "maxTextureWidth3D", "maxTextureHeight3D",
    "maxTextureDepth3D", "maxTextureDimensionCube", "maxTextureLayers", "linearTextureAlignmentBytes", "iosurfaceTextureAlignmentBytes",
    "iosurfaceReadOnlyTextureAlignmentBytes", "deviceLinearTextureAlignmentBytes", "deviceLinearReadOnlyTextureAlignmentBytes",
    "maxFunctionConstantIndices", "maxComputeThreadgroupMemoryAlignmentBytes", "maxInterpolatedComponents", "maxTessellationFactor",
    "maxIndirectBuffers", "maxIndirectTextures", "maxIndirectSamplers", "maxIndirectSamplersPerDevice", "maxFenceInstances", "maxViewportCount",
    "maxCustomSamplePositions", "maxVertexAmplificationFactor", "maxVertexAmplificationCount", "maxTextureBufferWidth", "maxComputeAttributes",
    "maxIOCommandsInFlight", "maxPredicatedNestingDepth", "maxAccelerationStructureLevels", "maxConstantBufferArguments"};
constexpr size_t kLimitCount = sizeof kLimits / sizeof *kLimits;
const uint32_t *deviceLimits(id, SEL) {
    static uint32_t table[kLimitCount + 16]; // the entries after these are newer than the target
    static std::once_flag once;
    std::call_once(once, [] {
        for (size_t i = 0; i < kLimitCount; i++) {
            uint64_t value = 0;
            if (kLimits[i] && !qemu_metal_answer(kLimits[i], &value)) qemu_metal_log("limits: the Mac has no %s", kLimits[i]);
            table[i] = (uint32_t)value;
        }
        const float line = 16, point = 511;
        memcpy(&table[0x68 / 4], &line, 4);
        memcpy(&table[0x6c / 4], &point, 4);
    });
    return table;
}
}
// The base class makes no queue from a descriptor. The number of command buffers one asks for the Mac's queue need not know.
static id queueWithDescriptor(id self, SEL, id) __attribute__((ns_returns_retained));
static id queueWithDescriptor(id self, SEL, id) {return [(id<MTLDevice>)self newCommandQueue];}

extern "C" void qemu_metal_give_limits(Class device) {
    class_replaceMethod(device, sel_registerName("limits"), (IMP)deviceLimits, "^I16@0:8");
    class_replaceMethod(device, sel_registerName("newCommandQueueWithDescriptor:"), (IMP)queueWithDescriptor, "@24@0:8@16");
}

extern "C" void qemu_metal_trace_base(Class device) {
    for (Class base = class_getSuperclass(device); base && base != [NSObject class]; base = class_getSuperclass(base)) {
        unsigned count = 0;
        Method *methods = class_copyMethodList(base, &count);
        for (unsigned i = 0; i < count; i++) {
            const SEL selector = method_getName(methods[i]);
            const char *name = sel_getName(selector);
            if (strncmp(name, "new", 3) || !(strstr(name, "Library") || strstr(name, "Pipeline") || strstr(name, "Function"))) continue;
            // Added only where the frontend's device has no method of its own.
            if (!class_addMethod(device, selector, (IMP)_objc_msgForward, method_getTypeEncoding(methods[i]))) continue;
            class_addMethod(device, sel_registerName((std::string(kBasePrefix) + name).c_str()), method_getImplementation(methods[i]),
                            method_getTypeEncoding(methods[i]));
        }
        free(methods);
    }
}

// A crash of a process with a device, into the Mac's log: the report the OS writes stays in the guest. Each frame is its image and the
// offset in it, with the nearest exported name; the process then ends as it would have.
namespace {
void crashed(int number, siginfo_t *info, void *context) {
    signal(number, SIG_DFL);
    void *frames[48];
    const int count = backtrace(frames, 48);
    qemu_metal_log("crash: signal %d at %p in %s", number, info ? info->si_addr : nullptr, getprogname());
    // Where it was, for the frames may not say: the program counter, the caller and the first arguments.
    if (const auto *state = context ? static_cast<ucontext_t *>(context)->uc_mcontext : nullptr) {
        const uint64_t places[] = {__darwin_arm_thread_state64_get_pc(state->__ss), __darwin_arm_thread_state64_get_lr(state->__ss)};
        for (uint64_t place : places) {
            Dl_info image = {};
            const bool known = dladdr(reinterpret_cast<void *>(place & 0xfffffffffull), &image) && image.dli_fname;
            const char *leaf = known ? strrchr(image.dli_fname, '/') : nullptr;
            qemu_metal_log("  at %#llx %s %s+0x%llx", (unsigned long long)place, leaf ? leaf + 1 : "?", known && image.dli_sname ? image.dli_sname : "?",
                           known && image.dli_saddr ? (unsigned long long)((place & 0xfffffffffull) - reinterpret_cast<uint64_t>(image.dli_saddr)) : 0ull);
        }
        const uint64_t *x = state->__ss.__x;
        qemu_metal_log("  x0 %#llx %#llx %#llx %#llx, x4 %#llx, x8 %#llx", x[0], x[1], x[2], x[3], x[4], x[8]);
    }
    for (int i = 0; i < count; i++) {
        Dl_info image = {};
        if (!dladdr(frames[i], &image) || !image.dli_fname) {qemu_metal_log("  #%d %p", i, frames[i]); continue;}
        const char *leaf = strrchr(image.dli_fname, '/');
        qemu_metal_log("  #%d %s+0x%lx %s+0x%lx", i, leaf ? leaf + 1 : image.dli_fname, (unsigned long)((char *)frames[i] - (char *)image.dli_fbase),
                       image.dli_sname ?: "?", image.dli_saddr ? (unsigned long)((char *)frames[i] - (char *)image.dli_saddr) : 0ul);
    }
    raise(number);
}
void uncaught(NSException *exception) {
    qemu_metal_log("exception: %s: %s", exception.name.UTF8String, exception.reason.UTF8String ?: "?");
    unsigned i = 0;
    for (NSNumber *address in exception.callStackReturnAddresses) {
        Dl_info image = {};
        void *frame = (void *)address.unsignedLongValue;
        if (i++ > 24 || !dladdr(frame, &image) || !image.dli_fname) continue;
        const char *leaf = strrchr(image.dli_fname, '/');
        qemu_metal_log("  %s+0x%lx %s", leaf ? leaf + 1 : image.dli_fname, (unsigned long)((char *)frame - (char *)image.dli_fbase), image.dli_sname ?: "?");
    }
}
}
extern "C" void qemu_metal_watch_crashes(void) {
    struct sigaction action = {};
    action.sa_sigaction = crashed;
    action.sa_flags = SA_SIGINFO | SA_RESETHAND;
    for (int number : {SIGSEGV, SIGBUS, SIGABRT, SIGTRAP, SIGILL}) sigaction(number, &action, nullptr);
    NSSetUncaughtExceptionHandler(uncaught);
}
