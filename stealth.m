// StealthKit - tanpa Theos, tanpa substrate, tanpa orion.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <string.h>
#import <AdSupport/ASIdentifierManager.h>

static NSArray *gBad = nil;

static BOOL bad(NSString *s) {
    if (s == nil || s.length == 0) return NO;
    if (gBad == nil) {
        gBad = @[
            @"/var/jb", @"cydia", @"sileo", @"zebra",
            @"unc0ver", @"checkra1n", @"palera1n", @"dopamine",
            @"mobilesubstrate", @"tweakloader", @"substrate",
            @"libhooker", @"ellekit", @"frida", @"cycript",
            @"livecontainer", @"sidestore", @"altstore",
            @"filza", @"appsync", @"jailbreak", @"choicy",
            @"mobileprovision",
            @"/etc/apt", @"/var/lib/dpkg"
        ];
    }
    for (NSUInteger i = 0; i < gBad.count; i++) {
        if ([s rangeOfString:gBad[i] options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

static void swapMethods(Class c, SEL orig, SEL repl) {
    Method a = class_getInstanceMethod(c, orig);
    Method b = class_getInstanceMethod(c, repl);
    if (a == NULL || b == NULL) return;
    method_exchangeImplementations(a, b);
}

@interface NSFileManager (StealthKit)
- (BOOL)sk_exists:(NSString *)path;
- (BOOL)sk_existsDir:(NSString *)path isDir:(BOOL *)flag;
- (BOOL)sk_readable:(NSString *)path;
- (BOOL)sk_writable:(NSString *)path;
- (NSDictionary *)sk_attrs:(NSString *)path error:(NSError **)e;
- (NSArray *)sk_contents:(NSString *)path error:(NSError **)e;
@end

@implementation NSFileManager (StealthKit)

- (BOOL)sk_exists:(NSString *)path {
    if (bad(path)) return NO;
    return [self sk_exists:path];
}

- (BOOL)sk_existsDir:(NSString *)path isDir:(BOOL *)flag {
    if (bad(path)) {
        if (flag) *flag = NO;
        return NO;
    }
    return [self sk_existsDir:path isDir:flag];
}

- (BOOL)sk_readable:(NSString *)path {
    if (bad(path)) return NO;
    return [self sk_readable:path];
}

- (BOOL)sk_writable:(NSString *)path {
    if (bad(path)) return NO;
    return [self sk_writable:path];
}

- (NSDictionary *)sk_attrs:(NSString *)path error:(NSError **)e {
    if (bad(path)) {
        if (e) *e = [NSError errorWithDomain:NSCocoaErrorDomain code:260 userInfo:nil];
        return nil;
    }
    return [self sk_attrs:path error:e];
}

- (NSArray *)sk_contents:(NSString *)path error:(NSError **)e {
    NSArray *r = [self sk_contents:path error:e];
    if (r == nil) return nil;
    if (bad(path)) return @[];
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:r.count];
    for (NSUInteger i = 0; i < r.count; i++) {
        NSString *full = [path stringByAppendingPathComponent:r[i]];
        if (!bad(full)) [out addObject:r[i]];
    }
    return out;
}

@end

@interface UIApplication (StealthKit)
- (BOOL)sk_canOpen:(NSURL *)url;
@end

@implementation UIApplication (StealthKit)
- (BOOL)sk_canOpen:(NSURL *)url {
    if (bad(url.absoluteString)) return NO;
    return [self sk_canOpen:url];
}
@end

@interface NSURL (StealthKit)
- (BOOL)sk_reachable:(NSError **)e;
@end

@implementation NSURL (StealthKit)
- (BOOL)sk_reachable:(NSError **)e {
    if (bad(self.path)) return NO;
    return [self sk_reachable:e];
}
@end

@interface NSProcessInfo (StealthKit)
- (NSDictionary *)sk_env;
@end

@implementation NSProcessInfo (StealthKit)
- (NSDictionary *)sk_env {
    NSDictionary *d = [self sk_env];
    if (d == nil) return nil;
    NSMutableDictionary *m = [d mutableCopy];
    [m removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
    [m removeObjectForKey:@"DYLD_LIBRARY_PATH"];
    [m removeObjectForKey:@"_MSSafeMode"];
    return m;
}
@end

@interface NSBundle (StealthKit)
- (NSString *)sk_pathFor:(NSString *)name ofType:(NSString *)type;
@end

@implementation NSBundle (StealthKit)
- (NSString *)sk_pathFor:(NSString *)name ofType:(NSString *)type {
    if ([name isEqualToString:@"embedded"]) return nil;
    if ([type isEqualToString:@"mobileprovision"]) return nil;
    return [self sk_pathFor:name ofType:type];
}
@end

@interface ASIdentifierManager (StealthKit)
- (NSUUID *)sk_advID;
- (BOOL)sk_advEnabled;
@end

@implementation ASIdentifierManager (StealthKit)
- (NSUUID *)sk_advID {
    static NSUUID *u = nil;
    if (u == nil) u = [NSUUID UUID];
    return u;
}
- (BOOL)sk_advEnabled {
    return YES;
}
@end

__attribute__((constructor))
static void stealthkit_init(void) {
    @autoreleasepool {
        Class fm = [NSFileManager class];
        swapMethods(fm, @selector(fileExistsAtPath:), @selector(sk_exists:));
        swapMethods(fm, @selector(fileExistsAtPath:isDirectory:), @selector(sk_existsDir:isDir:));
        swapMethods(fm, @selector(isReadableFileAtPath:), @selector(sk_readable:));
        swapMethods(fm, @selector(isWritableFileAtPath:), @selector(sk_writable:));
        swapMethods(fm, @selector(attributesOfItemAtPath:error:), @selector(sk_attrs:error:));
        swapMethods(fm, @selector(contentsOfDirectoryAtPath:error:), @selector(sk_contents:error:));

        swapMethods([UIApplication class], @selector(canOpenURL:), @selector(sk_canOpen:));

        Class nsurl = [NSURL class];
        if (class_getInstanceMethod(nsurl, @selector(sk_reachable:)) != NULL) {
            swapMethods(nsurl, @selector(checkResourceIsReachableAndReturnError:), @selector(sk_reachable:));
        }

        swapMethods([NSProcessInfo class], @selector(environment), @selector(sk_env));
        swapMethods([NSBundle class], @selector(pathForResource:ofType:), @selector(sk_pathFor:ofType:));

        Class adv = NSClassFromString(@"ASIdentifierManager");
        if (adv != Nil) {
            swapMethods(adv, @selector(advertisingIdentifier), @selector(sk_advID));
            swapMethods(adv, @selector(isAdvertisingTrackingEnabled), @selector(sk_advEnabled));
        }
    }
}
