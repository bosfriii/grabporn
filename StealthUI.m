#import <UIKit/UIKit.h>
#import "SKConfig.h"

@interface SKPanelVC : UIViewController <UITableViewDataSource, UITableViewDelegate>
@property (nonatomic, strong) UITableView *table;
@property (nonatomic, strong) NSArray<NSString *> *keys;
@property (nonatomic, strong) NSDictionary<NSString *, NSString *> *names;
@end

@implementation SKPanelVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.keys = SKModuleKeys();
    self.names = SKAllModules();

    self.view.backgroundColor = [UIColor colorWithWhite:0.08 alpha:1.0];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 16, self.view.bounds.size.width - 32, 30)];
    title.text = @"StealthKit";
    title.font = [UIFont boldSystemFontOfSize:22];
    title.textColor = [UIColor whiteColor];
    [self.view addSubview:title];

    UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(16, 46, self.view.bounds.size.width - 32, 20)];
    sub.text = @"nyalakan modul yang kamu butuhkan";
    sub.font = [UIFont systemFontOfSize:12];
    sub.textColor = [UIColor grayColor];
    [self.view addSubview:sub];

    self.table = [[UITableView alloc] initWithFrame:CGRectMake(0, 74, self.view.bounds.size.width,
                                                             self.view.bounds.size.height - 140)
                                             style:UITableViewStylePlain];
    self.table.dataSource = self;
    self.table.delegate = self;
    self.table.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
    self.table.separatorColor = [UIColor colorWithWhite:0.25 alpha:1.0];
    [self.view addSubview:self.table];

    UIButton *close = [UIButton buttonWithType:UIButtonTypeSystem];
    close.frame = CGRectMake(16, self.view.bounds.size.height - 56, self.view.bounds.size.width - 32, 44);
    [close setTitle:@"Tutup" forState:UIControlStateNormal];
    [close setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    close.backgroundColor = [UIColor colorWithWhite:0.2 alpha:1.0];
    close.layer.cornerRadius = 10;
    [close addTarget:self action:@selector(tutup) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:close];
}

- (void)tutup {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return self.keys.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cid = @"skcell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
        UISwitch *sw = [[UISwitch alloc] init];
        sw.tag = 900;
        cell.accessoryView = sw;
        cell.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
        cell.textLabel.textColor = [UIColor whiteColor];
        cell.detailTextLabel.textColor = [UIColor grayColor];
    }
    NSString *key = self.keys[indexPath.row];
    cell.textLabel.text = key;
    cell.detailTextLabel.text = self.names[key];
    UISwitch *sw = (UISwitch *)cell.accessoryView;
    sw.on = SKOn(key);
    sw.tag = 900 + indexPath.row;
    [sw removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    [sw addTarget:self action:@selector(ubah:) forControlEvents:UIControlEventValueChanged];
    return cell;
}

- (void)ubah:(UISwitch *)sw {
    NSInteger idx = sw.tag - 900;
    if (idx < 0 || idx >= (NSInteger)self.keys.count) return;
    SKSet(self.keys[idx], sw.isOn);
}

@end

#pragma mark - floating button

@interface SKFloat : NSObject
@property (nonatomic, strong) UIWindow *window;
+ (instancetype)shared;
- (void)install;
@end

@implementation SKFloat

+ (instancetype)shared {
    static SKFloat *s = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [[SKFloat alloc] init]; });
    return s;
}

- (void)install {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.window) return;
        UIWindowScene *scene = nil;
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
        }
        if (!scene) return;

        self.window = [[UIWindow alloc] initWithWindowScene:scene];
        self.window.frame = CGRectMake(0, 0, 60, 60);
        self.window.windowLevel = UIWindowLevelAlert + 10;
        self.window.rootViewController = [UIViewController new];
        self.window.backgroundColor = [UIColor clearColor];
        self.window.clipsToBounds = NO;

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
        btn.frame = CGRectMake(0, 0, 46, 46);
        btn.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.75];
        btn.layer.cornerRadius = 23;
        btn.layer.borderWidth = 1;
        btn.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.35].CGColor;
        [btn setTitle:@"SK" forState:UIControlStateNormal];
        [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:15];
        [btn addTarget:self action:@selector(buka) forControlEvents:UIControlEventTouchUpInside];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(geser:)];
        [btn addGestureRecognizer:pan];

        [self.window.rootViewController.view addSubview:btn];
        self.window.hidden = NO;

        CGSize sc = UIScreen.mainScreen.bounds.size;
        CGFloat x = [[NSUserDefaults standardUserDefaults] floatForKey:@"sk_px"];
        CGFloat y = [[NSUserDefaults standardUserDefaults] floatForKey:@"sk_py"];
        if (x <= 0 || y <= 0) { x = sc.width - 60; y = sc.height * 0.35; }
        self.window.center = CGPointMake(x + 23, y + 23);
    });
}

- (void)geser:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    CGPoint p = [g translationInView:v.superview];
    CGPoint newC = CGPointMake(self.window.center.x + p.x, self.window.center.y + p.y);
    self.window.center = newC;
    [g setTranslation:CGPointZero inView:v.superview];
    if (g.state == UIGestureRecognizerStateEnded) {
        [[NSUserDefaults standardUserDefaults] setFloat:newC.x - 23 forKey:@"sk_px"];
        [[NSUserDefaults standardUserDefaults] setFloat:newC.y - 23 forKey:@"sk_py"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
}

- (void)buka {
    UIViewController *root = self.window.rootViewController;
    SKPanelVC *vc = [SKPanelVC new];
    vc.modalPresentationStyle = UIModalPresentationPageSheet;
    [root presentViewController:vc animated:YES completion:nil];
}

@end

void SKInstallUI(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [[SKFloat shared] install];
    });
}
