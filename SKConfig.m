#import "SKConfig.h"

static NSString *const kPrefix = @"sk_";

BOOL SKOn(NSString *key) {
    id v = [[NSUserDefaults standardUserDefaults] objectForKey:[kPrefix stringByAppendingString:key]];
    if (v == nil) return YES;   // default: semua modul nyala
    return [v boolValue];
}

void SKSet(NSString *key, BOOL value) {
    [[NSUserDefaults standardUserDefaults] setBool:value forKey:[kPrefix stringByAppendingString:key]];
    [[NSUserDefaults standardUserDefaults] synchronize];
}

NSArray<NSString *> *SKModuleKeys(void) {
    return @[@"files", @"c_files", @"dyld", @"env", @"fork",
             @"antidebug", @"entitlements", @"provision",
             @"classlist", @"idfa", @"argv", @"appattest"];
}

NSDictionary<NSString *, NSString *> *SKAllModules(void) {
    return @{
        @"files":        @"Sembunyikan file jailbreak",
        @"c_files":      @"stat / lstat / access",
        @"dyld":         @"Sembunyikan library injektor",
        @"env":          @"Bersihkan DYLD_INSERT_LIBRARIES",
        @"fork":         @"fork() gagal",
        @"antidebug":    @"Anti-debug (sysctl / ptrace)",
        @"entitlements": @"Sembunyikan get-task-allow",
        @"provision":    @"Sembunyikan mobileprovision",
        @"classlist":    @"objc_getClass class injektor",
        @"idfa":         @"Advertising ID unik",
        @"argv":         @"Bersihkan argumen proses",
        @"appattest":    @"Matikan App Attest (risiko)"
    };
}
