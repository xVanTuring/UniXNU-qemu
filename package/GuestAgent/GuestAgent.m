// SPDX-License-Identifier: BSD-2-Clause-Patent
// A development helper inside the guest (run-qemu.py --agent): it connects to 10.0.2.101:7000, an address only QEMU's user network answers
// and which ends in RUN_DIR/agent.sock on this Mac, and serves scripts/guest-agent.py. Requests and answers are JSON objects, one to a line:
//   {"op":"log","match":"text"}        the unified log from now on, the lines whose process, subsystem or text contains it ("" = all)
//   {"op":"ls","path":...} {"op":"get","path":...} {"op":"put","path":...,"data":base64,"mode":420} {"op":"remove","path":...}
//   {"op":"apps"} {"op":"open","bundle":...} {"op":"register","path":...}      LaunchServices: list, launch, add an app bundle
// launchd starts only the jobs of its signed cache, so the helper starts in the place of one of them, a daemon of the application cryptex
// (which is on the Data volume here): it leaves a copy of itself running and becomes that daemon, webbookmarksd.original next to it. The
// copy runs as mobile, trusted by its CDHash (scripts/build-qemu-metal.py), and does nothing without that connection.
#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;
static int gSocket = -1;
static NSString *gMatch;
static id gStream;

static void answer(NSDictionary *value) {
    NSMutableData *line = [[NSJSONSerialization dataWithJSONObject:value options:0 error:nil] mutableCopy];
    if (!line) line = [[@"{\"error\":\"not JSON\"}" dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    [line appendBytes:"\n" length:1];
    @synchronized([NSJSONSerialization class]) {
        const uint8_t *bytes = line.bytes;
        for (size_t at = 0; at < line.length;) {
            const ssize_t sent = send(gSocket, bytes + at, line.length - at, 0);
            if (sent <= 0) return;
            at += (size_t)sent;
        }
    }
}
static id call(id target, const char *selector) {
    const SEL name = sel_registerName(selector);
    return [target respondsToSelector:name] ? ((id (*)(id, SEL))objc_msgSend)(target, name) : nil;
}

// The proxy answers respondsToSelector: by the event it holds, so its fields are asked for without that.
static NSString *field(id event, const char *name) {
    return ((id (*)(id, SEL))objc_msgSend)(event, sel_registerName(name)) ?: @"";
}
static void deliver(id event) {
    NSString *process = field(event, "process"), *subsystem = field(event, "subsystem"), *text = field(event, "composedMessage");
    if (!process.length && !text.length) text = [event description] ?: @"";
    NSString *match = gMatch;
    if (!match) return;
    if (match.length && ![process containsString:match] && ![subsystem containsString:match] && ![text containsString:match]) return;
    answer(@{@"log": text, @"process": process, @"subsystem": subsystem, @"category": field(event, "category"),
             @"pid": @(((int (*)(id, SEL))objc_msgSend)(event, sel_registerName("processIdentifier"))),
             @"type": @(((unsigned long long (*)(id, SEL))objc_msgSend)(event, sel_registerName("logType")))});
}
static void startLog(NSString *match) {
    gMatch = match;
    if (gStream) {answer(@{@"ok": @YES}); return;}
    dlopen("/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport", RTLD_NOW);
    id store = call(NSClassFromString(@"OSLogEventLiveStore"), "liveLocalStore");
    if (!store) {answer(@{@"error": @"no live log store"}); return;}
    ((void (*)(id, SEL, id))objc_msgSend)(store, sel_registerName("prepareWithCompletionHandler:"), ^(id source, NSError *error) {
        if (!source) {answer(@{@"error": error.description ?: @"no log source"}); return;}
        id stream = ((id (*)(id, SEL, id))objc_msgSend)([NSClassFromString(@"OSLogEventLiveStream") alloc], sel_registerName("initWithLiveSource:"), source);
        ((void (*)(id, SEL, id))objc_msgSend)(stream, sel_registerName("setEventHandler:"), ^(id event) {@autoreleasepool {deliver(event);}});
        ((void (*)(id, SEL, id))objc_msgSend)(stream, sel_registerName("setInvalidationHandler:"), ^(id unused, unsigned long long why, id position) {
            answer(@{@"error": [NSString stringWithFormat:@"the log stream ended (%llu)", why]});
            gStream = nil;
        });
        gStream = stream;
        ((void (*)(id, SEL))objc_msgSend)(stream, sel_registerName("activate"));
        answer(@{@"ok": @YES});
    });
}

static id workspace(void) {
    dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
    return call(NSClassFromString(@"LSApplicationWorkspace"), "defaultWorkspace");
}
static NSDictionary *serve(NSDictionary *request) {
    NSString *op = request[@"op"], *path = request[@"path"];
    NSFileManager *files = NSFileManager.defaultManager;
    NSError *error = nil;
    if ([op isEqual:@"ls"]) {
        NSArray *names = [files contentsOfDirectoryAtPath:path error:&error];
        if (!names) return @{@"error": error.description};
        NSMutableArray *rows = [NSMutableArray array];
        for (NSString *name in [names sortedArrayUsingSelector:@selector(compare:)]) {
            struct stat s = {};
            lstat([path stringByAppendingPathComponent:name].fileSystemRepresentation, &s);
            [rows addObject:@[name, @((s.st_mode & S_IFMT) == S_IFDIR), @(s.st_size), @(s.st_mode & 07777), @(s.st_uid), @(s.st_mtime)]];
        }
        return @{@"entries": rows};
    }
    if ([op isEqual:@"get"]) {
        NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&error];
        return data ? @{@"data": [data base64EncodedStringWithOptions:0]} : @{@"error": error.description};
    }
    if ([op isEqual:@"put"]) {
        NSData *data = [[NSData alloc] initWithBase64EncodedString:request[@"data"] ?: @"" options:0];
        if (![files createDirectoryAtPath:path.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:&error] ||
            ![data writeToFile:path options:0 error:&error]) return @{@"error": error.description ?: @"no data"};
        chmod(path.fileSystemRepresentation, (mode_t)[request[@"mode"] ?: @0644 intValue]);
        return @{@"ok": @YES};
    }
    if ([op isEqual:@"remove"]) return [files removeItemAtPath:path error:&error] ? @{@"ok": @YES} : @{@"error": error.description};
    if ([op isEqual:@"apps"]) {
        NSMutableArray *names = [NSMutableArray array];
        for (id app in call(workspace(), "allInstalledApplications")) {
            NSString *name = call(app, "applicationIdentifier");
            if (name) [names addObject:name];
        }
        return @{@"apps": names};
    }
    if ([op isEqual:@"open"]) {
        const BOOL opened = ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace(), sel_registerName("openApplicationWithBundleID:"), request[@"bundle"]);
        return opened ? @{@"ok": @YES} : @{@"error": @"not opened"};
    }
    if ([op isEqual:@"register"]) {
        // An app bundle that is in place already, as LaunchServices keeps a system app.
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
        if (!info) return @{@"error": @"no Info.plist"};
        NSMutableDictionary *entry = [info mutableCopy];
        entry[@"ApplicationType"] = @"System";
        entry[@"Path"] = path;
        entry[@"IsDeletable"] = @NO;
        entry[@"CodeInfoIdentifier"] = entry[@"SignerIdentity"] = info[@"CFBundleIdentifier"];
        entry[@"IsAdHocSigned"] = @YES;
        entry[@"SignatureVersion"] = @132352;
        const BOOL done = ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace(), sel_registerName("registerApplicationDictionary:"), entry);
        return done ? @{@"ok": @YES} : @{@"error": @"LaunchServices refused the bundle"};
    }
    return @{@"error": @"unknown op"};
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--serve")) {
        char path[1024], original[1040];
        uint32_t size = sizeof path;
        if (_NSGetExecutablePath(path, &size)) return 1;
        char *const arguments[] = {path, "--serve", NULL};
        posix_spawnattr_t attributes;
        posix_spawnattr_init(&attributes);
        // A session of its own: launchd ends a job's process group with the job.
        posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
        pid_t child = 0;
        posix_spawn(&child, path, NULL, &attributes, arguments, environ);
        snprintf(original, sizeof original, "%s.original", path);
        execv(original, argv);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    // The daemon starts again whenever it is asked for; one copy serves.
    const int lock = open("/private/var/mobile/Library/Caches/org.unixnu.guestagent.lock", O_CREAT | O_RDWR, 0600);
    if (lock >= 0 && flock(lock, LOCK_EX | LOCK_NB)) return 0;
    for (;; sleep(2)) @autoreleasepool {
        struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET, .sin_port = htons(7000)};
        inet_pton(AF_INET, "10.0.2.101", &to.sin_addr);
        const int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) continue;
        if (connect(s, (struct sockaddr *)&to, sizeof to)) {close(s); continue;}
        int on = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
        gSocket = s;
        answer(@{@"hello": NSProcessInfo.processInfo.operatingSystemVersionString});
        NSMutableData *held = [NSMutableData data];
        static uint8_t buffer[1 << 16];
        for (ssize_t got; (got = recv(s, buffer, sizeof buffer, 0)) > 0;) @autoreleasepool {
            [held appendBytes:buffer length:(size_t)got];
            for (;;) {
                const uint8_t *start = held.bytes, *end = memchr(start, '\n', held.length);
                if (!end) break;
                NSDictionary *request = [NSJSONSerialization JSONObjectWithData:[held subdataWithRange:NSMakeRange(0, (NSUInteger)(end - start))]
                                                                        options:0 error:nil];
                [held replaceBytesInRange:NSMakeRange(0, (NSUInteger)(end - start) + 1) withBytes:NULL length:0];
                if (![request isKindOfClass:[NSDictionary class]]) {answer(@{@"error": @"not a request"}); continue;}
                if ([request[@"op"] isEqual:@"log"]) startLog(request[@"match"] ?: @"");
                else @try {
                    answer(serve(request));
                } @catch (NSException *exception) {
                    answer(@{@"error": exception.description});
                }
            }
        }
        gMatch = nil;
        close(s);
    }
}
