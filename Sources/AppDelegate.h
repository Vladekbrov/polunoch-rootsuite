#import <UIKit/UIKit.h>

// ---------------------------------------------------------------------------
// RootSuite — one app, five glass surfaces (Dashboard / Exploit Research /
// Kernel Diagnostics / Research History / Settings), the full module table and
// the root chain.  Drawn in code: no storyboards, no assets.
// iOS 26 Liquid Glass: layered translucency, specular edges, springs, dark.
// The only root truth is RootProbe() — nothing here shows ROOTED without it.
// ---------------------------------------------------------------------------
@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) NSMutableArray *modules;      // NSDictionary per module
@property (nonatomic, strong) NSMutableIndexSet *selected;
@property (nonatomic, assign) BOOL running;

// ---- UI API (used by the glass surfaces) ----
- (void)rsRunSelectedWithCompletion:(void (^)(void))done;
- (void)rsRunChainWithCompletion:(void (^)(void))done;
- (void)rsToggleModule:(NSUInteger)idx;
- (BOOL)rsIsRunning;
- (void)rsRunPhase:(NSString *)phase;      // @"KCE", @"P2", @"P4"
- (void)rsShowLog:(void (^)(void))done;
- (void)rsProbeRoot:(void (^)(BOOL root))done;
- (NSString *)rsLastLogLines:(NSInteger)n;
- (NSString *)rsForensicPath;
- (void)rsShowLogWindowFrom:(UIViewController *)vc;
@end

typedef NSString * (^ExploitBlock)(void);

void AveLog(NSString *s);
void AvePost(NSString *s);
void AveSleep(int ms);
NSString *AveReadFile(NSString *path);
void AveSetStatus(NSString *s);
NSString *AveLogText(void);   // the whole log as a string (for visible views)