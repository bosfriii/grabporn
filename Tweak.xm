// StealthKit v3 - runtime-togglable anti-detection for LiveContainer guest apps
// Floating "SK" button opens a panel; every module checks its switch at call time.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#if __has_include(<sys/proc.h>)
#include <sys/proc.h>
#endif
extern int ptrace(int request, pid_t pid, caddr_t addr, int data);
#import <errno.h>
#import <Security/Security.h>
#import <AdSupport/ASIdentifierManager.h>
#import <DeviceCheck/DCAppAttestService.h>
#import "SKConfig.h"

void SKInstallUI(void);

static NSArray<NSString *> *gsBadList(void) {
    static NSArray *a = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        a = @[
            @"/var/jb", @"cydia", @"sileo", @"zebra", @"zbra://",
            @"unc0ver", @"checkra1n", @"palera1n", @"dopamine", @"xinaa15",
            @"mobilesubstrate", @"substrate", @"tweakinject", @"tweakloader",
            @"libhooker", @"ellekit", @"frida", @"objection", @"cycript",
            @"livecontainer", @"sidestore", @"altstore", @"stikdebug",
            @"filza", @"ifile", @"appsync", @"jailbreak",
            @"sslkillswitch", @"choicy", @"flexloader",
            @"/etc/apt", @"/var/lib/dpkg"
        ];
        return a;
    });
    return a;
}

static inline BOOL gsBad(NSString *s) {
    if (s == nil || s.length == 0) return NO;
    for (NSString *bad in gsBadList()) {
        if ([s rangeOfString:bad options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}
static inline BOOL gsBadC(const char *p) { return p ? gsBad(@(p)) : NO; }

#pragma mark - filesystem (ObjC)

%hook NSFileManager
- (BOOL)fileExistsAtPath:(NSString *)path {
    if (SKOn(@"files") && gsBad(path)) return NO;
    return %orig;
}
- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)flag {
    if (SKOn(@"files") && gsBad(path)) { if (flag) *flag = NO; return NO; }
    return %orig;
}
- (BOOL)isReadableFileAtPath:(NSString *)path {
    return (SKOn(@"files") && gsBad(path)) ? NO : %orig;
}
- (BOOL)isExecutableFileAtPath:(NSString *)path {
    return (SKOn(@"files") && gsBad(path)) ? NO : %orig;
}
- (NSDictionary *)attributesOfItemAtPath:(NSString *)path error:(NSError **)e {
    if (SKOn(@"files") && gsBad(path)) {
        if (e) *e = [NSError errorWithDomain:NSCocoaErrorDomain code:260 userInfo:nil];
        return nil;
    }
    return %orig;
}
- (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)e {
    NSArray *r = %orig;
    if (!SKOn(@"files")) return r;
    if (gsBad(path)) return @[];
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:r.count];
    for (NSString *item in r) {
        if (!gsBad([path stringByAppendingPathComponent:item])) [out addObject:item];
    }
    return out;
}
%end

%hook NSURL
- (BOOL)checkResourceIsReachableAndReturnError:(NSError **)e {
    return (SKOn(@"files") && gsBad(self.path)) ? NO : %orig;
}
%end

%hook UIApplication
- (BOOL)canOpenURL:(NSURL *)url {
    return (SKOn(@"files") && gsBad(url.absoluteString)) ? NO : %orig;
}
%end

#pragma mark - filesystem (C)

static int (*gs_orig_stat)(const char *, struct stat *);
static int (*gs_orig_lstat)(const char *, struct stat *);
static int (*gs_orig_access)(const char *, int);

static int gs_stat(const char *p, struct stat *b) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_stat(p, b);
}
static int gs_lstat(const char *p, struct stat *b) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_lstat(p, b);
}
static int gs_access(const char *p, int m) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_access(p, m);
}

#pragma mark - env / argv

static char *(*gs_orig_getenv)(const char *);
static char *gs_getenv(const char *name) {
    if (SKOn(@"env") && name && (!strcmp(name, "DYLD_INSERT_LIBRARIES") ||
        !strcmp(name, "DYLD_LIBRARY_PATH") || !strcmp(name, "_MSSafeMode"))) return NULL;
    return gs_orig_getenv(name);
}

%hook NSProcessInfo
- (NSDictionary *)environment {
    NSMutableDictionary *d = [%orig mutableCopy];
    if (SKOn(@"env")) {
        [d removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
        [d removeObjectForKey:@"DYLD_LIBRARY_PATH"];
        [d removeObjectForKey:@"_MSSafeMode"];
    }
    return d;
}
- (NSArray<NSString *> *)arguments {
    NSArray *a = %orig;
    if (!SKOn(@"argv")) return a;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:a.count];
    for (NSString *s in a) if (!gsBad(s)) [out addObject:s];
    return out;
}
%end

#pragma mark - dyld

static uint32_t (*gs_orig_count)(void);
static const char *(*gs_orig_name)(uint32_t);
static NSMutableArray<NSNumber *> *gsMap;

static void gsBuild(void) {
    if (gsMap) return;
    gsMap = [NSMutableArray array];
    uint32_t n = gs_orig_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = gs_orig_name(i);
        if (!nm) continue;
        if (!gsBad(@(nm))) [gsMap addObject:@(i)];
    }
}
static uint32_t gs_count(void) {
    if (!SKOn(@"dyld")) return gs_orig_count();
    gsBuild();
    return (uint32_t)gsMap.count;
}
static const char *gs_name(uint32_t i) {
    if (!SKOn(@"dyld")) return gs_orig_name(i);
    gsBuild();
    if (i >= gsMap.count) return NULL;
    return gs_orig_name((uint32_t)[gsMap[i] unsignedIntValue]);
}

#pragma mark - fork

static pid_t (*gs_orig_fork)(void);
static pid_t gs_fork(void) { return SKOn(@"fork") ? -1 : gs_orig_fork(); }

#pragma mark - anti debug

static int (*gs_orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int gs_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = gs_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (SKOn(@"antidebug") && r == 0 && name && namelen == 4 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID &&
        oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}
static int (*gs_orig_ptrace)(int, pid_t, caddr_t, int);
static int gs_ptrace(int req, pid_t pid, caddr_t a, int d) {
    if (SKOn(@"antidebug") && req == 31) return 0;
    return gs_orig_ptrace(req, pid, a, d);
}

#pragma mark - entitlements

static void *(*gs_orig_task)(void *, void *, void **);
static void *gs_task(void *t, void *ent, void **err) {
    if (SKOn(@"entitlements") && ent && CFEqual((CFTypeRef)ent, CFSTR("get-task-allow"))) return NULL;
    return gs_orig_task(t, ent, err);
}

#pragma mark - profile

%hook NSBundle
- (NSString *)pathForResource:(NSString *)name ofType:(NSString *)type {
    NSString *p = %orig;
    if (SKOn(@"provision") && ([name isEqualToString:@"embedded"] ||
        [type isEqualToString:@"mobileprovision"] || gsBad(p))) return nil;
    return p;
}
%end

#pragma mark - class list

static Class (*gs_orig_class)(const char *);
static Class gs_class(const char *name) {
    if (SKOn(@"classlist") && name) {
        NSString *s = @(name);
        if ([s isEqualToString:@"TweakLoader"] || [s isEqualToString:@"LiveContainer"] ||
            [s isEqualToString:@"SideStoreApp"] || [s isEqualToString:@"AltStore"] ||
            [s isEqualToString:@"LCAppInfo"] || [s isEqualToString:@"LCUtils"]) return Nil;
    }
    return gs_orig_class(name);
}

#pragma mark - idfa

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    if (!SKOn(@"idfa")) return %orig;
    static NSUUID *u = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ u = [NSUUID UUID]; });
    return u;
}
- (BOOL)isAdvertisingTrackingEnabled { return SKOn(@"idfa") ? YES : %orig; }
%end

#pragma mark - app attest

%hook DCAppAttestService
- (BOOL)isSupported {
    if (SKOn(@"appattest")) return NO;
    return %orig;
}
%end

#pragma mark - init

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)getenv, (void *)gs_getenv, (void **)&gs_orig_getenv);
        MSHookFunction((void *)stat, (void *)gs_stat, (void **)&gs_orig_stat);
        MSHookFunction((void *)lstat, (void *)gs_lstat, (void **)&gs_orig_lstat);
        MSHookFunction((void *)access, (void *)gs_access, (void **)&gs_orig_access);
        MSHookFunction((void *)dyld_image_count, (void *)gs_count, (void **)&gs_orig_count);
        MSHookFunction((void *)dyld_get_image_name, (void *)gs_name, (void **)&gs_orig_name);
        MSHookFunction((void *)fork, (void *)gs_fork, (void **)&gs_orig_fork);
        MSHookFunction((void *)sysctl, (void *)gs_sysctl, (void **)&gs_orig_sysctl);
        MSHookFunction((void *)ptrace, (void *)gs_ptrace, (void **)&gs_orig_ptrace);

        void *secTask = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        if (secTask) MSHookFunction(secTask, (void *)gs_task, (void **)&gs_orig_task);

        void *gc = dlsym(RTLD_DEFAULT, "objc_getClass");
        if (gc) MSHookFunction(gc, (void *)gs_class, (void **)&gs_orig_class);

        SKInstallUI();
    }
}
