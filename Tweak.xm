// StealthKit v3.1 - anti-detection untuk Grab / Gojek / Tokopedia di LiveContainer

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <errno.h>
#import <Security/Security.h>
#import <AdSupport/ASIdentifierManager.h>
#import <DeviceCheck/DCAppAttestService.h>
#import "SKConfig.h"

extern int ptrace(int request, pid_t pid, caddr_t addr, int data);

void SKInstallUI(void);

static NSArray<NSString *> *gsBadList(void) {
    static NSArray<NSString *> *list = nil;
    if (list == nil) {
        list = @[
            @"/var/jb", @"cydia", @"sileo", @"zebra", @"zbra://",
            @"unc0ver", @"checkra1n", @"palera1n", @"dopamine", @"xinaa15",
            @"mobilesubstrate", @"substrate", @"tweakinject", @"tweakloader",
            @"libhooker", @"ellekit", @"frida", @"objection", @"cycript",
            @"livecontainer", @"sidestore", @"altstore", @"stikdebug",
            @"filza", @"ifile", @"appsync", @"jailbreak",
            @"sslkillswitch", @"choicy", @"flexloader",
            @"/etc/apt", @"/var/lib/dpkg"
        ];
    }
    return list;
}

static inline BOOL gsBad(NSString *s) {
    if (s == nil || s.length == 0) return NO;
    NSArray *l = gsBadList();
    for (NSUInteger i = 0; i < l.count; i++) {
        NSString *bad = l[i];
        if ([s rangeOfString:bad options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

static inline BOOL gsBadC(const char *p) {
    if (p == NULL) return NO;
    return gsBad([NSString stringWithUTF8String:p]);
}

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
    if (SKOn(@"files") && gsBad(path)) return NO;
    return %orig;
}
- (BOOL)isExecutableFileAtPath:(NSString *)path {
    if (SKOn(@"files") && gsBad(path)) return NO;
    return %orig;
}
- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (SKOn(@"files") && gsBad(path)) return NO;
    return %orig;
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
    for (NSUInteger i = 0; i < r.count; i++) {
        NSString *item = r[i];
        NSString *full = [path stringByAppendingPathComponent:item];
        if (!gsBad(full)) [out addObject:item];
    }
    return out;
}
%end

%hook NSURL
- (BOOL)checkResourceIsReachableAndReturnError:(NSError **)e {
    if (SKOn(@"files") && gsBad(self.path)) return NO;
    return %orig;
}
%end

%hook UIApplication
- (BOOL)canOpenURL:(NSURL *)url {
    if (SKOn(@"files") && gsBad(url.absoluteString)) return NO;
    return %orig;
}
%end

static int (*gs_orig_stat)(const char *, struct stat *);
static int gs_stat(const char *p, struct stat *b) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_stat(p, b);
}

static int (*gs_orig_lstat)(const char *, struct stat *);
static int gs_lstat(const char *p, struct stat *b) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_lstat(p, b);
}

static int (*gs_orig_access)(const char *, int);
static int gs_access(const char *p, int m) {
    if (SKOn(@"c_files") && gsBadC(p)) { errno = ENOENT; return -1; }
    return gs_orig_access(p, m);
}

static char *(*gs_orig_getenv)(const char *);
static char *gs_getenv(const char *name) {
    if (SKOn(@"env") && name != NULL) {
        if (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0) return NULL;
        if (strcmp(name, "DYLD_LIBRARY_PATH") == 0) return NULL;
        if (strcmp(name, "_MSSafeMode") == 0) return NULL;
    }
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
    for (NSUInteger i = 0; i < a.count; i++) {
        NSString *s = a[i];
        if (!gsBad(s)) [out addObject:s];
    }
    return out;
}
%end

static uint32_t (*gs_orig_imgcount)(void);
static const char *(*gs_orig_imgname)(uint32_t);
static NSMutableArray<NSNumber *> *gsImgMap = nil;

static void gsBuildMap(void) {
    if (gsImgMap != nil) return;
    gsImgMap = [NSMutableArray array];
    uint32_t n = gs_orig_imgcount();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = gs_orig_imgname(i);
        if (nm == NULL) continue;
        NSString *s = [NSString stringWithUTF8String:nm];
        if (s == nil) continue;
        if (!gsBad(s)) [gsImgMap addObject:@(i)];
    }
}

static uint32_t gs_imgcount(void) {
    if (!SKOn(@"dyld")) return gs_orig_imgcount();
    gsBuildMap();
    return (uint32_t)gsImgMap.count;
}

static const char *gs_imgname(uint32_t i) {
    if (!SKOn(@"dyld")) return gs_orig_imgname(i);
    gsBuildMap();
    if (i >= gsImgMap.count) return NULL;
    NSNumber *n = gsImgMap[i];
    return gs_orig_imgname([n unsignedIntValue]);
}

static pid_t (*gs_orig_fork)(void);
static pid_t gs_fork(void) {
    if (SKOn(@"fork")) return -1;
    return gs_orig_fork();
}

static int (*gs_orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int gs_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = gs_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (!SKOn(@"antidebug")) return r;
    if (r != 0 || name == NULL || namelen != 4) return r;
    if (name[0] != CTL_KERN || name[1] != KERN_PROC || name[2] != KERN_PROC_PID) return r;
    if (oldp == NULL || oldlenp == NULL) return r;
    if (*oldlenp < sizeof(struct kinfo_proc)) return r;
    struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
    kp->kp_proc.p_flag &= ~P_TRACED;
    return r;
}

static int (*gs_orig_ptrace)(int, pid_t, caddr_t, int);
static int gs_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    if (SKOn(@"antidebug") && req == 31) return 0;
    return gs_orig_ptrace(req, pid, addr, data);
}

static void *(*gs_orig_secTask)(void *, void *, void **);
static void *gs_secTask(void *task, void *ent, void **err) {
    if (SKOn(@"entitlements") && ent != NULL) {
        if (CFEqual((CFTypeRef)ent, CFSTR("get-task-allow"))) return NULL;
    }
    return gs_orig_secTask(task, ent, err);
}

%hook NSBundle
- (NSString *)pathForResource:(NSString *)name ofType:(NSString *)type {
    NSString *p = %orig;
    if (!SKOn(@"provision")) return p;
    if ([name isEqualToString:@"embedded"]) return nil;
    if ([type isEqualToString:@"mobileprovision"]) return nil;
    if (gsBad(p)) return nil;
    return p;
}
%end

static NSArray<NSString *> *gsBadClasses(void) {
    static NSArray<NSString *> *list = nil;
    if (list == nil) {
        list = @[ @"TweakLoader", @"LiveContainer", @"SideStoreApp", @"AltStore",
                  @"LCAppInfo", @"LCUtils", @"LCTweakLoader" ];
    }
    return list;
}

static Class (*gs_orig_getClass)(const char *);
static Class gs_getClass(const char *name) {
    if (SKOn(@"classlist") && name != NULL) {
        NSString *s = [NSString stringWithUTF8String:name];
        if (s != nil) {
            NSArray *l = gsBadClasses();
            for (NSUInteger i = 0; i < l.count; i++) {
                if ([s isEqualToString:l[i]]) return Nil;
            }
        }
    }
    return gs_orig_getClass(name);
}

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    if (!SKOn(@"idfa")) return %orig;
    static NSUUID *gAdv = nil;
    if (gAdv == nil) gAdv = [NSUUID UUID];
    return gAdv;
}
- (BOOL)isAdvertisingTrackingEnabled {
    if (SKOn(@"idfa")) return YES;
    return %orig;
}
%end

%hook DCAppAttestService
- (BOOL)isSupported {
    if (SKOn(@"appattest")) return NO;
    return %orig;
}
%end

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)getenv, (void *)gs_getenv, (void **)&gs_orig_getenv);
        MSHookFunction((void *)stat, (void *)gs_stat, (void **)&gs_orig_stat);
        MSHookFunction((void *)lstat, (void *)gs_lstat, (void **)&gs_orig_lstat);
        MSHookFunction((void *)access, (void *)gs_access, (void **)&gs_orig_access);
        MSHookFunction((void *)dyld_image_count, (void *)gs_imgcount, (void **)&gs_orig_imgcount);
        MSHookFunction((void *)dyld_get_image_name, (void *)gs_imgname, (void **)&gs_orig_imgname);
        MSHookFunction((void *)fork, (void *)gs_fork, (void **)&gs_orig_fork);
        MSHookFunction((void *)sysctl, (void *)gs_sysctl, (void **)&gs_orig_sysctl);
        MSHookFunction((void *)ptrace, (void *)gs_ptrace, (void **)&gs_orig_ptrace);

        void *secTask = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        if (secTask != NULL) MSHookFunction(secTask, (void *)gs_secTask, (void **)&gs_orig_secTask);

        void *gc = dlsym(RTLD_DEFAULT, "objc_getClass");
        if (gc != NULL) MSHookFunction(gc, (void *)gs_getClass, (void **)&gs_orig_getClass);

        SKInstallUI();
    }
}
