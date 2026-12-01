// StealthKit minimal - Grab / Gojek / Tokopedia / Shopee di LiveContainer

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>
#import <dlfcn.h>
#import <string.h>
#import <unistd.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <errno.h>
#import <Security/Security.h>
#import <AdSupport/ASIdentifierManager.h>

extern int ptrace(int request, pid_t pid, caddr_t addr, int data);

static NSArray<NSString *> *badList(void) {
    static NSArray<NSString *> *l = nil;
    if (l == nil) {
        l = @[
            @"/var/jb", @"cydia", @"sileo", @"zebra",
            @"unc0ver", @"checkra1n", @"palera1n", @"dopamine",
            @"mobilesubstrate", @"tweakloader", @"substrate",
            @"libhooker", @"ellekit", @"frida", @"cycript",
            @"livecontainer", @"sidestore", @"altstore",
            @"filza", @"appsync", @"jailbreak", @"choicy",
            @"/etc/apt", @"/var/lib/dpkg"
        ];
    }
    return l;
}

static BOOL badPath(NSString *s) {
    if (s == nil || s.length == 0) return NO;
    NSArray *l = badList();
    for (NSUInteger i = 0; i < l.count; i++) {
        if ([s rangeOfString:l[i] options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

static BOOL badPathC(const char *p) {
    if (p == NULL) return NO;
    return badPath([NSString stringWithUTF8String:p]);
}

%hook NSFileManager
- (BOOL)fileExistsAtPath:(NSString *)path {
    if (badPath(path)) return NO;
    return %orig;
}
- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)flag {
    if (badPath(path)) { if (flag) *flag = NO; return NO; }
    return %orig;
}
- (BOOL)isReadableFileAtPath:(NSString *)path {
    if (badPath(path)) return NO;
    return %orig;
}
- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (badPath(path)) return NO;
    return %orig;
}
- (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)e {
    NSArray *r = %orig;
    if (badPath(path)) return @[];
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:r.count];
    for (NSUInteger i = 0; i < r.count; i++) {
        NSString *full = [path stringByAppendingPathComponent:r[i]];
        if (!badPath(full)) [out addObject:r[i]];
    }
    return out;
}
- (NSDictionary *)attributesOfItemAtPath:(NSString *)path error:(NSError **)e {
    if (badPath(path)) {
        if (e) *e = [NSError errorWithDomain:NSCocoaErrorDomain code:260 userInfo:nil];
        return nil;
    }
    return %orig;
}
%end

%hook NSURL
- (BOOL)checkResourceIsReachableAndReturnError:(NSError **)e {
    if (badPath(self.path)) return NO;
    return %orig;
}
%end

%hook UIApplication
- (BOOL)canOpenURL:(NSURL *)url {
    if (badPath(url.absoluteString)) return NO;
    return %orig;
}
%end

static int (*orig_stat)(const char *, struct stat *);
static int my_stat(const char *p, struct stat *b) {
    if (badPathC(p)) { errno = ENOENT; return -1; }
    return orig_stat(p, b);
}

static int (*orig_lstat)(const char *, struct stat *);
static int my_lstat(const char *p, struct stat *b) {
    if (badPathC(p)) { errno = ENOENT; return -1; }
    return orig_lstat(p, b);
}

static int (*orig_access)(const char *, int);
static int my_access(const char *p, int m) {
    if (badPathC(p)) { errno = ENOENT; return -1; }
    return orig_access(p, m);
}

static char *(*orig_getenv)(const char *);
static char *my_getenv(const char *name) {
    if (name != NULL) {
        if (strcmp(name, "DYLD_INSERT_LIBRARIES") == 0) return NULL;
        if (strcmp(name, "DYLD_LIBRARY_PATH") == 0) return NULL;
        if (strcmp(name, "_MSSafeMode") == 0) return NULL;
    }
    return orig_getenv(name);
}

%hook NSProcessInfo
- (NSDictionary *)environment {
    NSMutableDictionary *d = [%orig mutableCopy];
    [d removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
    [d removeObjectForKey:@"DYLD_LIBRARY_PATH"];
    [d removeObjectForKey:@"_MSSafeMode"];
    return d;
}
%end

static pid_t (*orig_fork)(void);
static pid_t my_fork(void) {
    return -1;
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r != 0 || name == NULL || namelen != 4) return r;
    if (name[0] != CTL_KERN || name[1] != KERN_PROC || name[2] != KERN_PROC_PID) return r;
    if (oldp == NULL || oldlenp == NULL) return r;
    if (*oldlenp < sizeof(struct kinfo_proc)) return r;
    struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
    kp->kp_proc.p_flag &= ~P_TRACED;
    return r;
}

static int (*orig_ptrace)(int, pid_t, caddr_t, int);
static int my_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    if (req == 31) return 0;
    return orig_ptrace(req, pid, addr, data);
}

static void *(*orig_secTask)(void *, void *, void **);
static void *my_secTask(void *task, void *ent, void **err) {
    if (ent != NULL && CFEqual((CFTypeRef)ent, CFSTR("get-task-allow"))) return NULL;
    return orig_secTask(task, ent, err);
}

%hook NSBundle
- (NSString *)pathForResource:(NSString *)name ofType:(NSString *)type {
    if ([name isEqualToString:@"embedded"]) return nil;
    if ([type isEqualToString:@"mobileprovision"]) return nil;
    NSString *p = %orig;
    if (badPath(p)) return nil;
    return p;
}
%end

%hook ASIdentifierManager
- (NSUUID *)advertisingIdentifier {
    static NSUUID *u = nil;
    if (u == nil) u = [NSUUID UUID];
    return u;
}
- (BOOL)isAdvertisingTrackingEnabled {
    return YES;
}
%end

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)getenv, (void *)my_getenv, (void **)&orig_getenv);
        MSHookFunction((void *)stat, (void *)my_stat, (void **)&orig_stat);
        MSHookFunction((void *)lstat, (void *)my_lstat, (void **)&orig_lstat);
        MSHookFunction((void *)access, (void *)my_access, (void **)&orig_access);
        MSHookFunction((void *)fork, (void *)my_fork, (void **)&orig_fork);
        MSHookFunction((void *)sysctl, (void *)my_sysctl, (void **)&orig_sysctl);
        MSHookFunction((void *)ptrace, (void *)my_ptrace, (void **)&orig_ptrace);

        void *st = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        if (st != NULL) MSHookFunction(st, (void *)my_secTask, (void **)&orig_secTask);
    }
}
