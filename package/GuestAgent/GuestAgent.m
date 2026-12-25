// SPDX-License-Identifier: BSD-2-Clause-Patent
// A development helper inside the guest (run-qemu.py --agent): it connects to 10.0.2.101:7000, an address only QEMU's user network answers
// and which ends in RUN_DIR/agent.sock on this Mac, and serves scripts/guest-agent.py. Requests and answers are JSON objects, one to a line:
//   {"op":"log","match":"text","debug":false}   the unified log from now on, the lines whose process, subsystem or text contains it ("" = all)
//   {"op":"ls","path":...} {"op":"get","path":...} {"op":"put","path":...,"data":base64,"mode":420} {"op":"remove","path":...}
//   {"op":"database","path":...}                                                LaunchServices' database as text, into a file
//   {"op":"extensions","point":...} {"op":"signal","pid":...,"signal":...,"after":0}   an extension point's extensions; kill(2) as mobile
//   {"op":"encoders"}                                                         video encoders, and a trial of each codec
//   {"op":"gestalt","keys":[...]}                                             MobileGestalt's answers, and AVFoundation's to AVGQ...
//   {"op":"preference","domain":...,"key":...,"value":base64 plist} {"op":"services","class":...}   cfprefsd; the I/O registry
//   {"op":"location","points":[[latitude,longitude,altitude,course,speed],...],"repeat":false}   where the iPad is, a point a second; no points: ends
//   {"op":"volume","path":...}                                                  the volume of a path
//   {"op":"apps"} {"op":"open","bundle":...} {"op":"record","bundle":...}      LaunchServices: list, launch, look up
// launchd starts only the jobs of its signed cache, so the helper starts in the place of one of them, a daemon of the application cryptex
// (which is on the Data volume here): it leaves a copy of itself running and becomes that daemon, webbookmarksd.original next to it. The
// copy runs as mobile, trusted by its CDHash (scripts/build-qemu-metal.py), and does nothing without that connection.
#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <VideoToolbox/VideoToolbox.h>
#import <objc/message.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xpc/xpc.h>

// The library has it; the iPhone SDK's header says that applications may not use it.
xpc_connection_t machService(const char *name, dispatch_queue_t queue, uint64_t flags) __asm__("_xpc_connection_create_mach_service");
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
    NSString *match;
    @synchronized([NSBundle class]) {match = gMatch;}
    if (!match) return;
    if (match.length && ![process containsString:match] && ![subsystem containsString:match] && ![text containsString:match]) return;
    answer(@{@"log": text, @"process": process, @"subsystem": subsystem, @"category": field(event, "category"),
             @"pid": @(((int (*)(id, SEL))objc_msgSend)(event, sel_registerName("processIdentifier"))),
             @"type": @(((unsigned long long (*)(id, SEL))objc_msgSend)(event, sel_registerName("logType")))});
}
// The log ends with the time its caller asked for, with the next request or with the connection, whichever is first. Lines that nobody
// reads would fill the socket on the Mac, and QEMU waits for room there with the whole guest.
static unsigned gLog;
static void endLog(void) {
    @synchronized([NSBundle class]) {gMatch = nil; gLog++;}
}
static void startLog(NSString *match, BOOL debug, double seconds) {
    unsigned number;
    @synchronized([NSBundle class]) {gMatch = match; number = ++gLog;}
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @synchronized([NSBundle class]) {if (gLog == number) gMatch = nil;}
    });
    if (gStream) {answer(@{@"ok": @YES}); return;}
    dlopen("/System/Library/PrivateFrameworks/LoggingSupport.framework/LoggingSupport", RTLD_NOW);
    id store = call(NSClassFromString(@"OSLogEventLiveStore"), "liveLocalStore");
    if (!store) {answer(@{@"error": @"no live log store"}); return;}
    ((void (*)(id, SEL, id))objc_msgSend)(store, sel_registerName("prepareWithCompletionHandler:"), ^(id source, NSError *error) {
        if (!source) {answer(@{@"error": error.description ?: @"no log source"}); return;}
        id stream = ((id (*)(id, SEL, id))objc_msgSend)([NSClassFromString(@"OSLogEventLiveStream") alloc], sel_registerName("initWithLiveSource:"), source);
        ((void (*)(id, SEL, id))objc_msgSend)(stream, sel_registerName("setEventHandler:"), ^(id event) {@autoreleasepool {deliver(event);}});
        ((void (*)(id, SEL, id))objc_msgSend)(stream, sel_registerName("setInvalidationHandler:"), ^(id unused, unsigned long long why, id position) {
            if (gMatch) answer(@{@"error": [NSString stringWithFormat:@"the log stream ended (%llu)", why]});
            gStream = nil;
        });
        // OSActivityStreamFlags: 0x100 the messages of level Info, 0x20 those of level Debug, which the processes otherwise never send.
        if (debug) ((void (*)(id, SEL, unsigned long long))objc_msgSend)(stream, sel_registerName("setFlags:"), 0x120);
        gStream = stream;
        ((void (*)(id, SEL))objc_msgSend)(stream, sel_registerName("activate"));
        answer(@{@"ok": @YES});
    });
}

// Declared, not sent by hand: a failed init releases its object, which ARC has to know.
@interface NSObject (LaunchServicesRecords)
- (instancetype)initWithBundleIdentifier:(NSString *)identifier allowPlaceholder:(BOOL)allow error:(NSError **)error;
- (instancetype)initWithBundleIdentifier:(NSString *)identifier requireValid:(BOOL)valid error:(NSError **)error;
@end
static id workspace(void) {
    dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
    return call(NSClassFromString(@"LSApplicationWorkspace"), "defaultWorkspace");
}
static void tell(id target, const char *selector) {     // a method without a result, which ARC must not take for an object
    ((void (*)(id, SEL))objc_msgSend)(target, sel_registerName(selector));
}
// The simulated location of CoreLocation, which Xcode sets on a device too: every application and the system get it, marked as simulated. The
// last point stays until the next request; without points the iPad has no location again.
static NSDictionary *locate(NSArray<NSArray<NSNumber *> *> *points, BOOL repeat) {
    static id simulation;
    static dispatch_source_t timer;
    static dispatch_queue_t queue;
    static NSUInteger next;
    static BOOL started;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("org.unixnu.location", DISPATCH_QUEUE_SERIAL);
        simulation = [NSClassFromString(@"CLSimulationManager") new];
    });
    if (!simulation) return @{@"error": @"CoreLocation has no simulation"};
    // Off in a new system, whose setup nobody went through. Each application still asks for its permission.
    if (points.count && !CLLocationManager.locationServicesEnabled)
        ((void (*)(id, SEL, BOOL))objc_msgSend)(CLLocationManager.class, sel_registerName("setLocationServicesEnabled:"), YES);
    dispatch_sync(queue, ^{
        if (timer) dispatch_source_cancel(timer);
        timer = nil;
        next = 0;
        if (!points.count) {
            tell(simulation, "stopLocationSimulation");
            tell(simulation, "clearSimulatedLocations");
            tell(simulation, "flush");
            started = NO;
            return;
        }
        timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
        dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, NSEC_PER_SEC, NSEC_PER_SEC / 20);
        dispatch_source_set_event_handler(timer, ^{
            @autoreleasepool {
                NSArray<NSNumber *> *p = points[MIN(next, points.count - 1)];
                const BOOL there = !repeat && next >= points.count - 1;
                CLLocation *location = [[CLLocation alloc] initWithCoordinate:CLLocationCoordinate2DMake(p[0].doubleValue, p[1].doubleValue)
                    altitude:p[2].doubleValue horizontalAccuracy:5 verticalAccuracy:5 course:p[3].doubleValue courseAccuracy:p[3].doubleValue < 0 ? -1 : 5
                    speed:there ? 0 : p[4].doubleValue speedAccuracy:0.5 timestamp:NSDate.date];
                tell(simulation, "clearSimulatedLocations");
                ((void (*)(id, SEL, id))objc_msgSend)(simulation, sel_registerName("appendSimulatedLocation:"), location);
                tell(simulation, "flush");
                if (!started) tell(simulation, "startLocationSimulation");
                started = YES;
                next++;
                if (repeat && next >= points.count) next = 1;
            }
        });
        dispatch_resume(timer);
    });
    return @{@"ok": @YES, @"services": @(CLLocationManager.locationServicesEnabled)};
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
    if ([op isEqual:@"history"]) {
        // Unified log entries already written (OSLogStore), the ones of the last seconds whose process, subsystem or text contains match.
        dlopen("/System/Library/Frameworks/OSLog.framework/OSLog", RTLD_NOW);
        Class storeClass = NSClassFromString(@"OSLogStore");
        id store = storeClass ? ((id (*)(id, SEL, NSError **))objc_msgSend)(storeClass, sel_registerName("localStoreAndReturnError:"), &error) : nil;
        if (!store) return @{@"error": error.description ?: @"no OSLogStore"};
        const double seconds = request[@"seconds"] ? [request[@"seconds"] doubleValue] : 60.0;
        NSDate *since = [NSDate dateWithTimeIntervalSinceNow:-seconds];
        id position = ((id (*)(id, SEL, id))objc_msgSend)(store, sel_registerName("positionWithDate:"), since);
        id entries = ((id (*)(id, SEL, unsigned long long, id, id, NSError **))objc_msgSend)(store,
            sel_registerName("entriesEnumeratorWithOptions:position:predicate:error:"), 0, position, nil, &error);
        if (!entries) return @{@"error": error.description ?: @"no entries"};
        NSMutableArray *rows = [NSMutableArray array];
        NSEnumerator *list = ((id (*)(id, SEL))objc_msgSend)(entries, sel_registerName("objectEnumerator"));
        for (id entry in list) {
            NSString *process = call(entry, "process") ?: @"", *subsystem = call(entry, "subsystem") ?: @"", *text = call(entry, "composedMessage") ?: @"";
            NSString *match = request[@"match"] ?: @"";
            if (match.length && ![process containsString:match] && ![subsystem containsString:match] && ![text containsString:match]) continue;
            NSDate *when = call(entry, "date");
            if (when && [when compare:since] == NSOrderedAscending) continue;
            if (rows.count >= 2000) break;
            [rows addObject:@{@"log": text, @"process": process, @"subsystem": subsystem, @"category": call(entry, "category") ?: @"",
                              @"pid": @(((int (*)(id, SEL))objc_msgSend)(entry, sel_registerName("processIdentifier"))),
                              @"type": @(((unsigned long long (*)(id, SEL))objc_msgSend)(entry, sel_registerName("logType")))}];
        }
        return @{@"entries": rows};
    }
    if ([op isEqual:@"exec"]) {
        // Run a program as this user and give its exit status and output.
        NSArray *given = request[@"args"] ?: @[];
        NSMutableArray *arguments = [NSMutableArray arrayWithObject:path];
        [arguments addObjectsFromArray:given];
        char **argv = calloc(arguments.count + 1, sizeof(char *));
        for (NSUInteger i = 0; i < arguments.count; i++) argv[i] = strdup([arguments[i] UTF8String]);
        int output[2];
        if (pipe(output)) return @{@"error": @(strerror(errno))};
        fcntl(output[1], F_SETFD, FD_CLOEXEC);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, output[1], 1);
        posix_spawn_file_actions_adddup2(&actions, output[1], 2);
        posix_spawn_file_actions_addclose(&actions, output[0]);
        pid_t child = 0;
        int spawned = posix_spawn(&child, path.fileSystemRepresentation, &actions, NULL, argv, environ);
        posix_spawn_file_actions_destroy(&actions);
        close(output[1]);
        if (spawned) { close(output[0]); return @{@"error": @(strerror(spawned))}; }
        NSMutableData *data = [NSMutableData data];
        char buffer[4096];
        ssize_t got;
        while ((got = read(output[0], buffer, sizeof buffer)) > 0) [data appendBytes:buffer length:got];
        close(output[0]);
        int status = 0;
        waitpid(child, &status, 0);
        return @{@"status": @(WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status)),
                 @"output": [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @""};
    }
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
    if ([op isEqual:@"register"] || [op isEqual:@"unregister"]) {
        // One application of /Applications for LaunchServices, or no longer: what installd tells it of a system application.
        NSURL *url = [NSURL fileURLWithPath:path isDirectory:YES];
        if ([op isEqual:@"unregister"])
            return ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace(), sel_registerName("unregisterApplication:"), url) ? @{@"ok": @YES} : @{@"error": @"not unregistered"};
        NSDictionary *(^describe)(NSString *, NSString *) = ^(NSString *place, NSString *type) {
            NSDictionary *information = [NSDictionary dictionaryWithContentsOfFile:[place stringByAppendingPathComponent:@"Info.plist"]];
            NSString *identifier = information[@"CFBundleIdentifier"];
            if (!identifier) return (NSDictionary *)nil;
            NSMutableDictionary *all = [@{
                @"ApplicationType": type, @"CFBundleIdentifier": identifier, @"CodeInfoIdentifier": identifier, @"CompatibilityState": @0, @"Path": place,
                @"IsContainerized": @YES, @"IsDeletable": @NO, @"IsAdHocSigned": @YES, @"SignerOrganization": @"Apple Inc.", @"SignatureVersion": @132352,
                @"SignerIdentity": @"Apple iPhone OS Application Signing", @"LSInstallType": @1, @"HasMIDBasedSINF": @0, @"MissingSINF": @0, @"FamilyID": @0,
                @"IsOnDemandInstallCapable": @0} mutableCopy];
            NSDictionary *entitlements = request[@"entitlements"][identifier];
            if (entitlements) all[@"Entitlements"] = entitlements;
            return (NSDictionary *)all;
        };
        // For a moment after its files came, /Applications can show an application as it was before: not there, or the old one.
        NSString *under = [@"/private/var/ngpu/applications" stringByAppendingPathComponent:path.lastPathComponent];
        NSData *(^list)(NSString *) = ^(NSString *place) {return [NSData dataWithContentsOfFile:[place stringByAppendingPathComponent:@"Info.plist"]];};
        for (int i = 0; i < 50 && list(under) && ![list(path) isEqual:list(under)]; i++) usleep(100000);
        NSMutableDictionary *application = [describe(path, @"System") mutableCopy];
        if (!application) return @{@"error": @"no application there"};
        NSMutableDictionary *extensions = [NSMutableDictionary dictionary];
        NSString *place = [path stringByAppendingPathComponent:@"PlugIns"];
        for (NSString *name in [files contentsOfDirectoryAtPath:place error:nil]) {
            NSMutableDictionary *extension = [describe([place stringByAppendingPathComponent:name], @"PluginKitPlugin") mutableCopy];
            if (!extension || ![name.pathExtension isEqual:@"appex"]) continue;
            extension[@"PluginOwnerBundleID"] = application[@"CFBundleIdentifier"];
            extensions[extension[@"CFBundleIdentifier"]] = extension;
        }
        application[@"_LSBundlePlugins"] = extensions;
        return ((BOOL (*)(id, SEL, id))objc_msgSend)(workspace(), sel_registerName("registerApplicationDictionary:"), application) ? @{@"ok": @YES}
            : @{@"error": @"LaunchServices did not take it"};
    }
    if ([op isEqual:@"location"]) return locate(request[@"points"], [request[@"repeat"] boolValue]);
    if ([op isEqual:@"terminate"]) {
        // The mobile user's processes of this name, before their files are replaced.
        int query[] = {CTL_KERN, KERN_PROC, KERN_PROC_UID, (int)getuid()}, ended = 0;
        size_t size = 0;
        if (sysctl(query, 4, NULL, &size, NULL, 0)) return @{@"error": @(strerror(errno))};
        NSMutableData *all = [NSMutableData dataWithLength:size += 32 * sizeof(struct kinfo_proc)];
        if (sysctl(query, 4, all.mutableBytes, &size, NULL, 0)) return @{@"error": @(strerror(errno))};
        const struct kinfo_proc *process = all.bytes;
        for (size_t i = 0; i < size / sizeof *process; i++)
            if (!strncmp(process[i].kp_proc.p_comm, [request[@"name"] UTF8String], MAXCOMLEN) && process[i].kp_proc.p_pid != getpid()) ended += !kill(process[i].kp_proc.p_pid, SIGKILL);
        return @{@"ok": @YES, @"ended": @(ended)};
    }
    if ([op isEqual:@"refresh"]) {
        // LaunchServices looks through all of /Applications again, which takes it a quarter of a minute.
        const SEL rebuild = sel_registerName("_LSPrivateRebuildApplicationDatabasesForSystemApps:internal:user:");
        if (![workspace() respondsToSelector:rebuild]) return @{@"error": @"LaunchServices has no such method"};
        const BOOL done = ((BOOL (*)(id, SEL, BOOL, BOOL, BOOL))objc_msgSend)(workspace(), rebuild, YES, YES, NO);
        return done ? @{@"ok": @YES} : @{@"error": @"LaunchServices did not look"};
    }
    if ([op isEqual:@"volume"]) {
        // The volume a path is on, as statfs and Foundation have it, and whether a bookmark of that volume leads back to it: LaunchServices
        // finds an application's extensions only on a volume that passes this.
        struct statfs volume = {};
        if (statfs(path.fileSystemRepresentation, &volume)) return @{@"error": @(strerror(errno))};
        NSURL *root = nil, *resolved = nil;
        id identifier = nil, resolvedIdentifier = nil;
        [[NSURL fileURLWithPath:path] getResourceValue:&root forKey:NSURLVolumeURLKey error:nil];
        [root getResourceValue:&identifier forKey:NSURLVolumeIdentifierKey error:nil];
        NSError *problem = nil;
        NSData *bookmark = [root bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:&problem];
        if (bookmark) resolved = [NSURL URLByResolvingBookmarkData:bookmark options:0 relativeToURL:nil bookmarkDataIsStale:nil error:&problem];
        [resolved getResourceValue:&resolvedIdentifier forKey:NSURLVolumeIdentifierKey error:nil];
        NSMutableString *values = [NSMutableString string];
        for (NSURLResourceKey key in @[NSURLIsRegularFileKey, NSURLIsDirectoryKey, NSURLIsPackageKey, NSURLIsExecutableKey, NSURLIsReadableKey, NSURLIsSymbolicLinkKey,
                                       NSURLIsVolumeKey, NSURLFileResourceIdentifierKey, NSURLVolumeIdentifierKey, NSURLFileIdentifierKey, NSURLCanonicalPathKey,
                                       NSURLParentDirectoryURLKey, NSURLFileSizeKey, NSURLContentModificationDateKey, NSURLFileSecurityKey, NSURLIsHiddenKey,
                                       @"_NSURLFileIDKey", @"_NSURLVolumeIDKey", @"_NSURLIsApplicationKey", @"_NSURLIsTrashFolderKey", @"_NSURLPathKey"]) {
            id value = nil;
            NSError *failure = nil;
            [[NSURL fileURLWithPath:path] getResourceValue:&value forKey:key error:&failure];
            [values appendFormat:@"\n  %@ = %@%@", key, value, failure ? [@" " stringByAppendingString:failure.description] : @""];
        }
        return @{@"volume": [NSString stringWithFormat:@"%s from %s (%s) fsid %x:%x flags %x\nroot %@ identifier %@\nbookmark %lu bytes -> %@ identifier %@ %@%@",
            volume.f_mntonname, volume.f_mntfromname, volume.f_fstypename, volume.f_fsid.val[0], volume.f_fsid.val[1], volume.f_flags,
            root, identifier, (unsigned long)bookmark.length, resolved, resolvedIdentifier, problem ?: @"", values]};
    }
    if ([op isEqual:@"database"]) {
        // LaunchServices' own text of its database, into a file.
        workspace();
        bool (*display)(FILE *, const char *, const uid_t *, NSArray *, NSArray *, NSDictionary *, unsigned long long, NSError **) = dlsym(RTLD_DEFAULT, "_LSDisplayData");
        FILE *file = display ? fopen(path.fileSystemRepresentation, "w") : NULL;
        if (!file) return @{@"error": @"no database text"};
        const bool shown = display(file, NULL, NULL, nil, nil, nil, 0, NULL);
        fclose(file);
        return @{@"ok": @(shown)};
    }
    if ([op isEqual:@"extensions"]) {
        // The extensions of an extension point, as the plug-in service finds them for its clients.
        NSError *problem = nil;
        NSArray *found = ((NSArray *(*)(id, SEL, id, NSError **))objc_msgSend)(NSClassFromString(@"NSExtension"),
            sel_registerName("extensionsWithMatchingAttributes:error:"), @{@"NSExtensionPointName": request[@"point"]}, &problem);
        NSMutableArray *names = [NSMutableArray array];
        for (id extension in found) [names addObject:call(extension, "identifier") ?: @"?"];
        return problem ? @{@"error": problem.description} : @{@"extensions": names};
    }
    if ([op isEqual:@"preference"]) {
        // The mobile user's preference KEY of DOMAIN, in any host: written first if there is a value (a property list), then read.
        CFStringRef domain = (__bridge CFStringRef)request[@"domain"], key = (__bridge CFStringRef)request[@"key"];
        if (request[@"value"]) {
            NSData *data = [[NSData alloc] initWithBase64EncodedString:request[@"value"] options:0];
            id value = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL];
            CFPreferencesSetValue(key, (__bridge CFPropertyListRef)value, domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
            CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
        }
        id now = CFBridgingRelease(CFPreferencesCopyValue(key, domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost));
        return @{@"value": now ? [now description] : @"none"};
    }
    if ([op isEqual:@"encoders"]) {
        // The video encoders of the system, and what a frame of each codec comes to with them.
        CFArrayRef list = NULL;
        VTCopyVideoEncoderList(NULL, &list);
        NSMutableArray *encoders = [NSMutableArray array];
        for (NSDictionary *encoder in (__bridge NSArray *)list) [encoders addObject:[encoder description]];
        if (list) CFRelease(list);
        NSMutableDictionary *tried = [NSMutableDictionary dictionary];
        for (int trial = 0; trial < 6; trial++) {
            const CMVideoCodecType codec = (CMVideoCodecType[]){kCMVideoCodecType_H264, kCMVideoCodecType_HEVC, kCMVideoCodecType_JPEG}[trial % 3];
            const uint32_t name = CFSwapInt32HostToBig(codec);
            NSString *key = [NSString stringWithFormat:@"%.4s%s", (const char *)&name, trial < 3 ? "" : ", low latency"];
            NSDictionary *specification = trial < 3 ? nil : @{(id)kVTVideoEncoderSpecification_EnableLowLatencyRateControl: @YES};
            VTCompressionSessionRef session = NULL;
            OSStatus status = VTCompressionSessionCreate(NULL, 1280, 720, codec, (__bridge CFDictionaryRef)specification, NULL, NULL, NULL, NULL, &session);
            if (status || !session) {tried[key] = [NSString stringWithFormat:@"no session: %d", (int)status]; continue;}
            VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
            VTSessionSetProperty(session, kVTCompressionPropertyKey_AverageBitRate, (__bridge CFTypeRef)@4000000);
            VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFTypeRef)@30);
            CFTypeRef encoder = NULL;
            VTSessionCopyProperty(session, kVTCompressionPropertyKey_EncoderID, NULL, &encoder);
            CVPixelBufferRef picture = NULL;
            CVPixelBufferCreate(NULL, 1280, 720, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, (__bridge CFDictionaryRef)@{(id)kCVPixelBufferIOSurfacePropertiesKey: @{}}, &picture);
            __block NSString *outcome = @"nothing came";
            const CFAbsoluteTime begin = CFAbsoluteTimeGetCurrent();
            for (int frame = 0; frame < 30; frame++)
                status = VTCompressionSessionEncodeFrameWithOutputHandler(session, picture, CMTimeMake(frame, 30), kCMTimeInvalid, NULL, NULL, ^(OSStatus result, VTEncodeInfoFlags flags, CMSampleBufferRef sample) {
                    outcome = [NSString stringWithFormat:@"result %d, %zu bytes", (int)result, sample ? CMSampleBufferGetTotalSampleSize(sample) : 0];
                });
            VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
            tried[key] = [NSString stringWithFormat:@"%@: status %d, %@, 30 frames in %.0f ms", CFBridgingRelease(encoder), (int)status, outcome, (CFAbsoluteTimeGetCurrent() - begin) * 1000];
            CVPixelBufferRelease(picture);
            VTCompressionSessionInvalidate(session);
            CFRelease(session);
        }
        return @{@"encoders": encoders, @"tried": tried};
    }
    if ([op isEqual:@"gestalt"]) {
        // What the device says of itself (MobileGestalt).
        CFTypeRef (*copyAnswer)(CFStringRef, CFDictionaryRef) = (CFTypeRef (*)(CFStringRef, CFDictionaryRef))dlsym(dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW), "MGCopyAnswer");
        // AVFoundation has a list of its own (AVGestalt), whose questions begin with AVGQ; "AVGQ" alone stands for them all.
        void *capture = dlopen("/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture", RTLD_NOW);
        float (*number)(NSString *, float) = (float (*)(NSString *, float))dlsym(capture, "AVGestaltGetFloatAnswerWithDefault");
        BOOL (*truth)(NSString *, BOOL) = (BOOL (*)(NSString *, BOOL))dlsym(capture, "AVGestaltGetBoolAnswerWithDefault");
        int (*integer)(NSString *, int) = (int (*)(NSString *, int))dlsym(capture, "AVGestaltGetIntegerAnswerWithDefault");
        NSArray *(*questions)(void) = (NSArray *(*)(void))dlsym(capture, "AVGestaltGetQuestions");
        NSMutableDictionary *answers = [NSMutableDictionary dictionary];
        NSArray *keys = request[@"keys"];
        const bool known = number && truth && integer && questions;
        if ([keys containsObject:@"AVGQ"] && known) keys = questions();
        for (NSString *key in keys) {
            if ([key hasPrefix:@"AVGQ"]) {
                // A question of another kind gets the default back.
                if (!known) answers[key] = @"unknown";
                else if (truth(key, YES) == truth(key, NO)) answers[key] = truth(key, NO) ? @"yes" : @"no";
                else if (integer(key, INT_MIN) != INT_MIN) answers[key] = @(integer(key, 0)).description;
                else answers[key] = isnan(number(key, NAN)) ? @"none" : [NSString stringWithFormat:@"%g", (double)number(key, 0)];
                continue;
            }
            id value = copyAnswer ? CFBridgingRelease(copyAnswer((__bridge CFStringRef)key, NULL)) : nil;
            answers[key] = value ? [value description] : @"none";
        }
        return @{@"gestalt": answers};
    }
    if ([op isEqual:@"services"]) {
        // The I/O registry's services of a class, with their properties.
        NSMutableArray *found = [NSMutableArray array];
        io_iterator_t iterator = 0;
        IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching([request[@"class"] UTF8String]), &iterator);
        for (io_service_t service; (service = IOIteratorNext(iterator)); IOObjectRelease(service)) {
            io_name_t name = "";
            CFMutableDictionaryRef properties = NULL;
            IORegistryEntryGetName(service, name);
            IORegistryEntryCreateCFProperties(service, &properties, NULL, 0);
            [found addObject:[NSString stringWithFormat:@"%s %@", name, CFBridgingRelease(properties)]];
        }
        if (iterator) IOObjectRelease(iterator);
        return @{@"services": found};
    }
    if ([op isEqual:@"signal"]) {
        const pid_t pid = [request[@"pid"] intValue];
        const int number = [request[@"signal"] intValue];
        const double after = [request[@"after"] doubleValue]; // so that a log can follow what happens
        if (after > 0) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(after * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{kill(pid, number);});
        else if (kill(pid, number)) return @{@"error": @(strerror(errno))};
        return @{@"ok": @YES};
    }
    if ([op isEqual:@"record"]) {
        // What LaunchServices says of an application or an extension: its record, or the error of the lookup, with and without its validation.
        workspace();   // loads the classes
        NSMutableDictionary *answers = [NSMutableDictionary dictionary];
        for (NSString *name in @[@"LSApplicationRecord", @"LSApplicationExtensionRecord"])
            for (NSNumber *valid in @[@NO, @YES]) {
                NSError *problem = nil;
                const BOOL application = [name isEqual:@"LSApplicationRecord"];
                id record = [NSClassFromString(name) alloc];
                record = application ? [record initWithBundleIdentifier:request[@"bundle"] allowPlaceholder:!valid.boolValue error:&problem]
                                     : [record initWithBundleIdentifier:request[@"bundle"] requireValid:valid.boolValue error:&problem];
                NSString *text = record ? [NSString stringWithFormat:@"%@ %@", record, application ? call(record, "applicationState") : @""]
                                        : [NSString stringWithFormat:@"%@ %@", problem, problem.userInfo];
                answers[[NSString stringWithFormat:@"%@ valid=%@", name, valid]] = text;
            }
        // The same extension as the plug-in service sees it.
        id proxy = ((id (*)(id, SEL, id))objc_msgSend)(NSClassFromString(@"LSPlugInKitProxy"), sel_registerName("pluginKitProxyForIdentifier:"), request[@"bundle"]);
        id owner = proxy ? call(proxy, "containingBundle") : nil;
        NSMutableString *facts = [NSMutableString stringWithFormat:@"%@ url %@ owner %@ (%@)", proxy, proxy ? call(proxy, "bundleURL") : nil, owner, [owner class]];
        for (NSString *name in @[@"isPlaceholder", @"isInstalled", @"isRestricted", @"isLaunchProhibited", @"isDeletable", @"isRemovedSystemApp", @"isOnSystemVolume"]) {
            const SEL selector = NSSelectorFromString(name);
            for (id object in owner ? @[proxy, owner] : @[])
                if ([object respondsToSelector:selector])
                    [facts appendFormat:@" %@.%@=%d", object == proxy ? @"plugin" : @"owner", name, ((BOOL (*)(id, SEL))objc_msgSend)(object, selector)];
        }
        if (owner) [facts appendFormat:@" owner url %@", call(owner, "bundleURL")];
        answers[@"plugin"] = facts;
        id record = [[NSClassFromString(@"LSApplicationExtensionRecord") alloc] initWithBundleIdentifier:request[@"bundle"] requireValid:NO error:NULL];
        if (record) answers[@"owner record"] = [NSString stringWithFormat:@"%@", call(record, "containingBundleRecord")];
        return @{@"record": answers};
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
    // The camera service (package/Camera) subscribes to its events when it first runs; launchd starts it for a message to its job.
    xpc_connection_t camera = machService("com.apple.continuitycaptured", NULL, 0);
    xpc_connection_set_event_handler(camera, ^(xpc_object_t event) {});
    xpc_connection_resume(camera);
    xpc_connection_send_message(camera, xpc_dictionary_create(NULL, NULL, 0));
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
                if ([request[@"op"] isEqual:@"log"]) {
                    startLog(request[@"match"] ?: @"", [request[@"debug"] boolValue], [request[@"seconds"] ?: @20 doubleValue]);
                    continue;
                }
                endLog();
                @try {
                    answer(serve(request));
                } @catch (NSException *exception) {
                    answer(@{@"error": exception.description});
                }
            }
        }
        endLog();
        close(s);
    }
}
