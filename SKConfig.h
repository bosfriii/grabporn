#import <Foundation/Foundation.h>

BOOL SKOn(NSString *key);
void SKSet(NSString *key, BOOL value);
NSDictionary<NSString *, NSString *> *SKAllModules(void);
NSArray<NSString *> *SKModuleKeys(void);
