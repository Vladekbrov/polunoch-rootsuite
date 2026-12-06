// ---------------------------------------------------------------------------
// RSRootSuiteUI.m
// ---------------------------------------------------------------------------
#import "RSRootSuiteUI.h"
#import "RSGlass.h"
#import "AppDelegate.h"
#import "Modules.h"
#import "Root.h"
#import "Util.h"
#import <QuartzCore/QuartzCore.h>
#import <sys/sysctl.h>

static AppDelegate *RSApp(void) {
    return (AppDelegate *)[UIApplication sharedApplication].delegate;
}

// ---- the REAL device facts, read at run time -------------------------------
// These used to be hardcoded strings left over from the iPhone 12 mini
// research phase ("iPhone13,1 (iPhone 12 mini)", "Apple A14", "26.2 beta 1",
// "23C5027f"), so the dashboard described a different phone than the one it
// was running on.  Read them from the OS instead.
static NSString *RSSysCtl(NSString *key) {
    size_t sz = 0;
    if (sysctlbyname(key.UTF8String, NULL, &sz, NULL, 0) != 0 || sz == 0) return @"?";
    char *buf = (char *)malloc(sz + 1);
    if (!buf) return @"?";
    if (sysctlbyname(key.UTF8String, buf, &sz, NULL, 0) != 0) { free(buf); return @"?"; }
    buf[sz] = 0;
    NSString *v = [NSString stringWithUTF8String:buf];
    free(buf);
    return v.length ? v : @"?";
}

static NSString *RSDeviceModel(void) {
    NSString *hw = RSSysCtl(@"hw.machine");
    NSString *name = [[UIDevice currentDevice] name];   // e.g. "iPhone (вЂпёЏ)"
    return [NSString stringWithFormat:@"%@ вЂ” %@", hw, name];
}

static NSString *RSChipName(void) {
    // hw.cpusubtype / the SoC is not exposed directly; use the model prefix.
    NSString *hw = RSSysCtl(@"hw.machine");
    NSInteger major = 0;
    NSScanner *sc = [NSScanner scannerWithString:hw];
    [sc scanString:@"iPhone" intoString:NULL];
    [sc scanInteger:&major];
    // iPhone16,x = A18, iPhone15,x = A17/A18 Pro, iPhone14,x = A15/A16 ...
    if (major >= 18) return @"Apple A-series (new generation)";
    if (major >= 16) return @"Apple A18 / A18 Pro";
    if (major >= 15) return @"Apple A16 / A17 Pro";
    if (major >= 14) return @"Apple A15 / A16";
    if (major >= 13) return @"Apple A14 / A15";
    return @"Apple A-series";
}

static NSString *RSOSVersion(void) {
    return [[UIDevice currentDevice] systemVersion];
}

static NSString *RSOBuild(void) {
    return RSSysCtl(@"kern.osversion");
}

// ---- a glass logo: concentric hexagon (the RootSuite core) ---------------
@interface RSLogoView : UIView
@end

@implementation RSLogoView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        CGRect r = CGRectInset(self.bounds, 6, 6);
        CAShapeLayer *hex = [CAShapeLayer layer];
        UIBezierPath *p = [UIBezierPath bezierPath];
        CGFloat cx = CGRectGetMidX(r), cy = CGRectGetMidY(r);
        CGFloat rad = MIN(r.size.width, r.size.height) / 2.0;
        for (int i = 0; i < 6; i++) {
            CGFloat a = (CGFloat)(M_PI_2 + i * M_PI / 3.0);
            CGPoint pt = CGPointMake(cx + rad * cosf(a), cy + rad * sinf(a));
            if (i == 0) [p moveToPoint:pt]; else [p addLineToPoint:pt];
        }
        [p closePath];
        hex.path = p.CGPath;
        hex.fillColor = NULL;
        hex.strokeColor = [UIColor colorWithWhite:1.0 alpha:0.85].CGColor;
        hex.lineWidth = 2.0;
        hex.lineJoin = kCALineJoinRound;
        CAGradientLayer *g = [CAGradientLayer layer];
        g.frame = self.bounds;
        g.colors = @[(id)[RSGlass rsAccent].CGColor, (id)[UIColor colorWithRed:0.55 green:0.40 blue:1.0 alpha:1].CGColor];
        g.startPoint = CGPointMake(0, 0); g.endPoint = CGPointMake(1, 1);
        g.mask = hex;
        [self.layer addSublayer:g];
        CALayer *core = [CALayer layer];
        CGFloat csz = 9;
        core.frame = CGRectMake(cx - csz / 2, cy - csz / 2, csz, csz);
        core.backgroundColor = [UIColor whiteColor].CGColor;
        core.cornerRadius = csz / 2;
        core.shadowColor = [RSGlass rsAccent].CGColor;
        core.shadowRadius = 9; core.shadowOpacity = 1; core.shadowOffset = CGSizeZero;
        [self.layer addSublayer:core];
    }
    return self;
}
@end

// ===========================================================================
// 1. DASHBOARD
// ===========================================================================
@implementation RSDashboardVC {
    UILabel *_rootPill;
    UILabel *_statusLabel;
    UILabel *_runCountLabel;
    UIButton *_runButton;
    BOOL _root;
}

- (void)loadView {
    [super loadView];
    self.view.backgroundColor = [RSGlass rsCanvas];
    // ambient gradient depth behind the glass
    CAGradientLayer *amb = [CAGradientLayer layer];
    amb.frame = self.view.bounds;
    amb.colors = @[(id)[UIColor colorWithRed:0.06 green:0.08 blue:0.16 alpha:1].CGColor,
                   (id)[UIColor colorWithRed:0.02 green:0.02 blue:0.04 alpha:1].CGColor];
    [self.view.layer insertSublayer:amb atIndex:0];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 16;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:20],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-24],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-40],
    ]];

    // ---- hero card: logo, title, ROOTSTATE pill ----
    UIView *hero = [[UIView alloc] init];
    hero.translatesAutoresizingMaskIntoConstraints = NO;
    [RSGlass rsStyleCard:hero radius:28];   // layered glass material (no live UIGlassEffect panel)
    [stack addArrangedSubview:hero];

    RSLogoView *logo = [[RSLogoView alloc] initWithFrame:CGRectMake(0, 0, 64, 64)];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    logo.userInteractionEnabled = NO;
    [hero addSubview:logo];

    UILabel *title = [RSGlass rsLabel:@"RootSuite" style:RSTextLargeTitle];
    _rootPill = [[RSGlass rsLabel:@"ROOTSTATE NO" style:RSTextTitle color:[RSGlass rsBad]] retain];
    _rootPill.textAlignment = NSTextAlignmentRight;
    UILabel *sub = [RSGlass rsLabel:[NSString stringWithFormat:
                    @"iOS root research вЂ” %@ / iOS %@", RSDeviceModel(), RSOSVersion()]
                    style:RSTextCaption color:[RSGlass rsInk2]];
    [hero addSubview:logo]; [hero addSubview:title];
    [hero addSubview:_rootPill]; [hero addSubview:sub];
    [NSLayoutConstraint activateConstraints:@[
        [logo.topAnchor constraintEqualToAnchor:hero.topAnchor constant:18],
        [logo.leadingAnchor constraintEqualToAnchor:hero.leadingAnchor constant:18],
        [logo.widthAnchor constraintEqualToConstant:64], [logo.heightAnchor constraintEqualToConstant:64],
        [title.centerYAnchor constraintEqualToAnchor:logo.centerYAnchor constant:-6],
        [title.leadingAnchor constraintEqualToAnchor:logo.trailingAnchor constant:14],
        [title.trailingAnchor constraintEqualToAnchor:_rootPill.leadingAnchor constant:-10],
        [_rootPill.centerYAnchor constraintEqualToAnchor:logo.centerYAnchor constant:-6],
        [_rootPill.trailingAnchor constraintEqualToAnchor:hero.trailingAnchor constant:-18],
        [sub.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:3],
        [sub.leadingAnchor constraintEqualToAnchor:title.leadingAnchor],
        [sub.trailingAnchor constraintEqualToAnchor:hero.trailingAnchor constant:-18],
        [sub.bottomAnchor constraintEqualToAnchor:hero.bottomAnchor constant:-16],
    ]];

    // ---- device / build facts ----
    UIView *facts = [[UIView alloc] init];
    facts.translatesAutoresizingMaskIntoConstraints = NO;
    [RSGlass rsStyleCard:facts radius:22];   // layered glass material (no live UIGlassEffect panel)
    [stack addArrangedSubview:facts];
    NSArray *factPairs = @[
        @[@"Device", RSDeviceModel()],
        @[@"Chip", RSChipName()],
        @[@"iOS", RSOSVersion()],
        @[@"Build", RSOBuild()],
        @[@"Kernelcache UUID", @"вЂ”"],
        @[@"KASLR slide", @"вЂ”"],
    ];
    UIStackView *fstack = [[UIStackView alloc] init];
    fstack.axis = UILayoutConstraintAxisVertical; fstack.spacing = 8;
    fstack.translatesAutoresizingMaskIntoConstraints = NO;
    [facts addSubview:fstack];
    for (NSArray *pair in factPairs) {
        UILabel *k = [RSGlass rsLabel:pair[0] style:RSTextCaption color:[RSGlass rsInk3]];
        UILabel *v = [RSGlass rsLabel:pair[1] style:RSTextMono color:[RSGlass rsInk]];
        v.textAlignment = NSTextAlignmentRight;
        v.adjustsFontSizeToFitWidth = YES;
        [fstack addArrangedSubview:k]; [fstack addArrangedSubview:v];
        [k setContentHuggingPriority:UILayoutPriorityDefaultHigh forAxis:UILayoutConstraintAxisHorizontal];
        [v setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    }
    [NSLayoutConstraint activateConstraints:@[
        [fstack.topAnchor constraintEqualToAnchor:facts.topAnchor constant:16],
        [fstack.leadingAnchor constraintEqualToAnchor:facts.leadingAnchor constant:16],
        [fstack.trailingAnchor constraintEqualToAnchor:facts.trailingAnchor constant:-16],
        [fstack.bottomAnchor constraintEqualToAnchor:facts.bottomAnchor constant:-16],
    ]];

    // ---- research status summary (real counts from the evidence) ----
    UILabel *sumTitle = [RSGlass rsLabel:@"Research status" style:RSTextHeadline];
    [stack addArrangedSubview:sumTitle];
    NSArray *stats = @[
        @[@(RSStatusConfirmed), @"4"],
        @[@(RSStatusExperimental), @"3"],
        @[@(RSStatusHypothesis), @"45"],
        @[@(RSStatusFailed), @"6"],
    ];
    UIStackView *cards = [[UIStackView alloc] init];
    cards.axis = UILayoutConstraintAxisHorizontal; cards.spacing = 10;
    cards.distribution = UIStackViewDistributionFillEqually;
    cards.translatesAutoresizingMaskIntoConstraints = NO;
    for (NSArray *s in stats) {
        RSResearchStatus st = (RSResearchStatus)[s[0] integerValue];
        UIView *c = [[UIView alloc] init];
        c.translatesAutoresizingMaskIntoConstraints = NO;
        [RSGlass rsStyleCard:c radius:18];
        UILabel *n = [RSGlass rsLabel:s[1] style:RSTextTitle color:[RSGlass rsStatusColor:st]];
        UILabel *l = [RSGlass rsLabel:[RSGlass rsStatusName:st] style:RSTextCaption color:[RSGlass rsInk3]];
        [c addSubview:n]; [c addSubview:l];
        [NSLayoutConstraint activateConstraints:@[
            [n.topAnchor constraintEqualToAnchor:c.topAnchor constant:10],
            [n.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
            [l.topAnchor constraintEqualToAnchor:n.bottomAnchor constant:2],
            [l.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
            [l.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-10],
        ]];
        [cards addArrangedSubview:c];
    }
    [stack addArrangedSubview:cards];

    // ---- the big run button (the chain, like Dopamine's one big action) ----
    _runButton = [[RSGlass rsButton:@"Run root chain" kind:RSButtonAccent] retain];
    _runButton.translatesAutoresizingMaskIntoConstraints = NO;
    [stack addArrangedSubview:_runButton];
    [_runButton.heightAnchor constraintEqualToConstant:56].active = YES;
    [_runButton addTarget:self action:@selector(runChain) forControlEvents:UIControlEventTouchUpInside];

    _runCountLabel = [[RSGlass rsLabel:@"" style:RSTextCaption color:[RSGlass rsInk3]] retain];
    _runCountLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:_runCountLabel];

    _statusLabel = [[RSGlass rsLabel:@"" style:RSTextCallout color:[RSGlass rsInk2]] retain];
    _statusLabel.numberOfLines = 2;
    _statusLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:_statusLabel];

    UIButton *logRow = [RSGlass rsRowWithIcon:@"text.alignleft" title:@"Log" detail:@"share / copy"
                                    chevron:YES];
    [stack addArrangedSubview:logRow];
    [logRow.heightAnchor constraintEqualToConstant:52].active = YES;
    [logRow addTarget:self action:@selector(showLog) forControlEvents:UIControlEventTouchUpInside];

    UIButton *probeRow = [RSGlass rsRowWithIcon:@"arrow.clockwise" title:@"Refresh ROOTSTATE"
                                         detail:@"live probe" chevron:YES];
    [stack addArrangedSubview:probeRow];
    [probeRow.heightAnchor constraintEqualToConstant:52].active = YES;
    [probeRow addTarget:self action:@selector(refreshRoot:) forControlEvents:UIControlEventTouchUpInside];

    [self refreshRoot:nil];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    // No periodic probe: the 3s timer plus a live RootProbe on the log path
    // was part of the heap-corruption window.  ROOTSTATE updates on appear and
    // on the explicit refresh row (Settings -> ROOTSTATE / the pull gesture).
    [self refreshRoot:nil];
}

- (void)refreshRoot:(id)_ {
    @try {
    [RSApp() rsProbeRoot:^(BOOL root) {
        _root = root;
        _rootPill.text = root ? @"ROOTSTATE YES" : @"ROOTSTATE NO";
        _rootPill.textColor = root ? [RSGlass rsGood] : [RSGlass rsBad];
        NSString *st = [RSApp() rsIsRunning] ? @"running..." : (root
            ? @"uid 0 confirmed by a live write probe" : @"no root yet вЂ” run the chain");
        self->_statusLabel.text = st;
        [self _pulsePill];
    }];
    _runCountLabel.text = [NSString stringWithFormat:@"%lu modules В· %@",
        (unsigned long)[RSApp() selected].count,
        [RSApp() rsIsRunning] ? @"run in progress" : @"tap Run to start"];
    } @catch (NSException *e) {
        AvePost(S(@"[ui] refreshRoot threw: %@ / %@", e.name, e.reason));
    }
}

- (void)_pulsePill {
    [UIView animateWithDuration:0.18 animations:^{
        self->_rootPill.transform = CGAffineTransformMakeScale(1.06, 1.06);
    } completion:^(BOOL done) {
        [UIView animateWithDuration:0.26 delay:0 usingSpringWithDamping:0.55
            initialSpringVelocity:0.4 options:0 animations:^{
            self->_rootPill.transform = CGAffineTransformIdentity;
        } completion:nil];
    }];
}

- (void)runChain {
    @try {
    if ([RSApp() rsIsRunning]) return;
    [RSGlass rsPress:_runButton];
    _runButton.enabled = NO;
    [_runButton setTitle:@"RunningвЂ¦" forState:UIControlStateNormal];
    _statusLabel.text = @"chain started вЂ” see the Log tab / log window for live output";
    [RSApp() rsRunChainWithCompletion:^{
        dispatch_async(dispatch_get_main_queue(), ^{
            _runButton.enabled = YES;
            [_runButton setTitle:@"Run root chain" forState:UIControlStateNormal];
            [self refreshRoot:nil];
        });
    }];
    } @catch (NSException *e) {
        AvePost(S(@"[ui] runChain threw: %@ / %@", e.name, e.reason));
    }
}

- (void)showLog {
    @try { [RSApp() rsShowLog:nil]; }
    @catch (NSException *e) { AvePost(S(@"[ui] showLog threw: %@ / %@", e.name, e.reason)); }
}
@end

// ===========================================================================
// 2. EXPLOIT RESEARCH  (the live module table, grouped by status)
// ===========================================================================
@implementation RSExploitResearchVC {
    UILabel *_countLabel;
    NSMutableDictionary *_cards;      // module index -> card, for live selection updates
}

- (void)loadView {
    [super loadView];
    self.view.backgroundColor = [RSGlass rsCanvas];
    CAGradientLayer *amb = [CAGradientLayer layer];
    amb.frame = self.view.bounds;
    amb.colors = @[(id)[UIColor colorWithRed:0.05 green:0.06 blue:0.14 alpha:1].CGColor,
                   (id)[UIColor colorWithRed:0.02 green:0.02 blue:0.04 alpha:1].CGColor];
    [self.view.layer insertSublayer:amb atIndex:0];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical; stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-40],
    ]];

    UIButton *runSel = [RSGlass rsButton:@"Run selected" kind:RSButtonAccent];
    [runSel.heightAnchor constraintEqualToConstant:52].active = YES;
    [runSel addTarget:self action:@selector(runSelected) forControlEvents:UIControlEventTouchUpInside];
    UIButton *runChain = [RSGlass rsButton:@"Run full chain (112477 в†’ 112611 в†’ 86950)" kind:RSButtonPlain];
    [runChain.heightAnchor constraintEqualToConstant:48].active = YES;
    [runChain addTarget:self action:@selector(runChain) forControlEvents:UIControlEventTouchUpInside];
    _countLabel = [[RSGlass rsLabel:@"" style:RSTextCaption color:[RSGlass rsInk3]] retain];
    _countLabel.text = [NSString stringWithFormat:@"selected: %lu", (unsigned long)[RSApp() selected].count];
    [stack addArrangedSubview:_countLabel]; [stack addArrangedSubview:runSel]; [stack addArrangedSubview:runChain];
    _cards = [[NSMutableDictionary alloc] init];   // +1: raw ivar, no ARC - an autoreleased dict here is a dangling pointer (the pool drain freed it and UIKit reused the memory as _UICustomTraitStorage)

    // group the live modules by their status field
    NSMutableDictionary *groups = [NSMutableDictionary dictionary];
    NSArray *mods = [RSApp() modules];
    NSMutableArray *order = [NSMutableArray array];
    for (NSDictionary *m in mods) {
        NSString *key = m[@"status"] ?: @"OTHER";
        if (!groups[key]) { groups[key] = [NSMutableArray array]; [order addObject:key]; }
        [groups[key] addObject:m];
    }
    for (NSString *key in order) {
        UILabel *h = [RSGlass rsLabel:key style:RSTextHeadline color:[RSGlass rsInk2]];
        [stack addArrangedSubview:h];
        for (NSDictionary *m in groups[key]) {
            [stack addArrangedSubview:[self cardForModule:m]];
        }
    }
}

- (UIView *)cardForModule:(NSDictionary *)m {
    NSUInteger idx = [[RSApp() modules] indexOfObject:m];
    BOOL sel = [[RSApp() selected] containsIndex:idx];
    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    [RSGlass rsStyleCard:card radius:18];
    UILabel *name = [RSGlass rsLabel:m[@"name"] style:RSTextHeadline];
    UILabel *desc = [RSGlass rsLabel:m[@"desc"] style:RSTextCaption color:[RSGlass rsInk2]];
    desc.numberOfLines = 3;
    UIView *pill = [RSGlass rsStatusPill:[self statusForModule:m]];
    UIButton *hit = [UIButton buttonWithType:UIButtonTypeCustom];
    hit.translatesAutoresizingMaskIntoConstraints = NO;
    hit.accessibilityLabel = m[@"name"];
    hit.tag = (NSInteger)idx;
    [hit addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    hit.layer.cornerRadius = 18; hit.layer.cornerCurve = kCACornerCurveContinuous;
    hit.layer.borderWidth = sel ? 1.4 : 0.6;
    hit.layer.borderColor = (sel ? [RSGlass rsAccent] : [UIColor colorWithWhite:1 alpha:0.16]).CGColor;
    [card addSubview:hit];
    [card addSubview:name]; [card addSubview:desc]; [card addSubview:pill];
    [NSLayoutConstraint activateConstraints:@[
        [hit.topAnchor constraintEqualToAnchor:card.topAnchor],
        [hit.leadingAnchor constraintEqualToAnchor:card.leadingAnchor],
        [hit.trailingAnchor constraintEqualToAnchor:card.trailingAnchor],
        [hit.bottomAnchor constraintEqualToAnchor:card.bottomAnchor],
        [name.topAnchor constraintEqualToAnchor:card.topAnchor constant:12],
        [name.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [name.trailingAnchor constraintEqualToAnchor:pill.leadingAnchor constant:-8],
        [pill.centerYAnchor constraintEqualToAnchor:name.centerYAnchor],
        [pill.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
        [desc.topAnchor constraintEqualToAnchor:name.bottomAnchor constant:3],
        [desc.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [desc.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
        [desc.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-12],
    ]];
    [card.heightAnchor constraintGreaterThanOrEqualToConstant:62].active = YES;
    _cards[@(idx)] = card;
    return card;
}

- (RSResearchStatus)statusForModule:(NSDictionary *)m {
    NSString *s = m[@"status"];
    if ([s isEqualToString:@"PROVEN"]) return RSStatusConfirmed;
    if ([s isEqualToString:@"ROOT2K"]) return RSStatusExperimental;
    if ([s isEqualToString:@"PUBLIC"]) return RSStatusHypothesis;
    return RSStatusHypothesis;
}

- (void)toggle:(UIButton *)b {
    // A UIKit action must never be able to kill the process: any exception here
    // used to terminate the app with no report.  Log it and stay alive.
    @try {
    NSUInteger idx = (NSUInteger)b.tag;
    if (!b || idx == NSNotFound) return;
    [RSApp() rsToggleModule:idx];
    BOOL sel = [[RSApp() selected] containsIndex:idx];
    // update the card in place (a manual loadView is forbidden by UIKit and
    // crashes views that are already loaded)
    UIView *card = _cards ? _cards[@(idx)] : nil;
    if (card) {
        b.layer.borderWidth = sel ? 1.4 : 0.6;
        b.layer.borderColor = (sel ? [RSGlass rsAccent]
                                   : [UIColor colorWithWhite:1 alpha:0.16]).CGColor;
    }
    _countLabel.text = [NSString stringWithFormat:@"selected: %lu",
                        (unsigned long)[RSApp() selected].count];
    } @catch (NSException *e) {
        AvePost([NSString stringWithFormat:@"[ui] toggle threw: %@ / %@", e.name, e.reason]);
    }
}

- (void)runSelected {
    if ([RSApp() rsIsRunning]) return;
    if ([RSApp() selected].count == 0) {
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Nothing selected"
            message:@"Tap a module card to select it." preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:a animated:YES completion:nil];
        return;
    }
    @try {
        [RSApp() rsRunSelectedWithCompletion:nil];
    } @catch (NSException *e) {
        AvePost(S(@"[ui] runSelected threw: %@ / %@", e.name, e.reason));
    }
}

- (void)runChain {
    if ([RSApp() rsIsRunning]) return;
    @try {
        [RSApp() rsRunChainWithCompletion:nil];
    } @catch (NSException *e) {
        AvePost(S(@"[ui] runChain threw: %@ / %@", e.name, e.reason));
    }
}
@end

// ===========================================================================
// 3. KERNEL DIAGNOSTICS
// ===========================================================================
@implementation RSKernelDiagnosticsVC {
    UITextView *_tail;
    NSTimer *_tailTimer;
}

- (void)loadView {
    [super loadView];
    self.view.backgroundColor = [RSGlass rsCanvas];
    CAGradientLayer *amb = [CAGradientLayer layer];
    amb.frame = self.view.bounds;
    amb.colors = @[(id)[UIColor colorWithRed:0.04 green:0.05 blue:0.12 alpha:1].CGColor,
                   (id)[UIColor colorWithRed:0.02 green:0.02 blue:0.04 alpha:1].CGColor];
    [self.view.layer insertSublayer:amb atIndex:0];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical; stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-40],
    ]];

    // phase buttons
    UILabel *pt = [RSGlass rsLabel:@"Phases" style:RSTextHeadline];
    [stack addArrangedSubview:pt];
    UIButton *bKCE = [RSGlass rsRowWithIcon:@"internaldrive" title:@"KCE вЂ” kernelcache dump" detail:nil chevron:YES];
    UIButton *bP2 = [RSGlass rsRowWithIcon:@"arrow.triangle.2.circlepath" title:@"P2 вЂ” close-vs-spam + reclaim" detail:nil chevron:YES];
    UIButton *bP4 = [RSGlass rsRowWithIcon:@"square.stack.3d.up" title:@"P4 вЂ” surface dereq control" detail:nil chevron:YES];
    for (UIButton *b in @[bKCE, bP2, bP4]) {
        [b.heightAnchor constraintEqualToConstant:54].active = YES;
        [stack addArrangedSubview:b];
    }
    bKCE.tag = 1001; bP2.tag = 1002; bP4.tag = 1003;
    [bKCE addTarget:self action:@selector(phase:) forControlEvents:UIControlEventTouchUpInside];
    [bP2 addTarget:self action:@selector(phase:) forControlEvents:UIControlEventTouchUpInside];
    [bP4 addTarget:self action:@selector(phase:) forControlEvents:UIControlEventTouchUpInside];

    // confirmed crash finding
    [stack addArrangedSubview:[self findingCard]];
    // kernelcache identity
    [stack addArrangedSubview:[self kcCard]];
    // live log tail
    UILabel *lt = [RSGlass rsLabel:@"Live log tail" style:RSTextHeadline];
    [stack addArrangedSubview:lt];
    _tail = [[UITextView alloc] initWithFrame:CGRectZero];
    _tail.translatesAutoresizingMaskIntoConstraints = NO;
    _tail.editable = NO; _tail.backgroundColor = [UIColor colorWithWhite:0 alpha:0.35];
    _tail.textColor = [UIColor colorWithRed:0.55 green:0.95 blue:0.70 alpha:1];
    _tail.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    _tail.layer.cornerRadius = 14; _tail.layer.cornerCurve = kCACornerCurveContinuous;
    _tail.layer.borderWidth = 0.5; _tail.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.14].CGColor;
    [_tail.heightAnchor constraintEqualToConstant:180].active = YES;
    [stack addArrangedSubview:_tail];
    [self refreshTail];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    // 5s, not 1.5s: the kernel tail is a TextKit view and the crash's stack lives
    // in that layout engine - slow cadence + hard char cap (see -refreshTail)
    _tailTimer = [NSTimer scheduledTimerWithTimeInterval:5.0 target:self
                                                selector:@selector(refreshTail) userInfo:nil repeats:YES];
    [self refreshTail];
}
- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [_tailTimer invalidate]; _tailTimer = nil;
}
- (void)refreshTail {
    @try {
    NSString *t = [RSApp() rsLastLogLines:12] ?: @"(no log yet)";
    if (t.length > 3000) t = [t substringFromIndex:t.length - 3000];   // hard cap for the layout engine
    _tail.text = t;
    } @catch (NSException *e) {
        AvePost([NSString stringWithFormat:@"[ui] refreshTail threw: %@ / %@", e.name, e.reason]);
    }
}

- (UIView *)findingCard {
    UIView *c = [[UIView alloc] init];
    c.translatesAutoresizingMaskIntoConstraints = NO;
    [RSGlass rsStyleCard:c radius:22];   // layered glass material (no live UIGlassEffect panel)
    UILabel *h = [RSGlass rsLabel:@"Confirmed crash mechanics (4 panics, exact build)" style:RSTextHeadline];
    UILabel *ins = [RSGlass rsLabel:@"casa x8, x9, [x10]   @ pc+0x72418" style:RSTextMono color:[RSGlass rsWarn]];
    UILabel *src = [RSGlass rsLabel:@"x10 = x0 + 8;  x0 = [this + 0xd8]  (ldr in the caller)" style:RSTextMonoSmall color:[RSGlass rsInk2]];
    UILabel *far = [RSGlass rsLabel:@"far == x0 + 8  (x0=8 twice; x0=0x7204459e0 twice)" style:RSTextMonoSmall color:[RSGlass rsInk2]];
    UILabel *st = [RSGlass rsLabel:@"UAF NOT confirmed вЂ” object identity and +0xd8 semantics open" style:RSTextCaption color:[RSGlass rsBad]];
    st.numberOfLines = 2;
    for (UILabel *l in @[h, ins, src, far, st]) {
        l.numberOfLines = l.numberOfLines ?: 1;
        [c addSubview:l];
    }
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:@[h, ins, src, far, st]];
    s.axis = UILayoutConstraintAxisVertical; s.spacing = 6;
    s.translatesAutoresizingMaskIntoConstraints = NO;
    [c addSubview:s];
    [NSLayoutConstraint activateConstraints:@[
        [s.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [s.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [s.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [s.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-14],
    ]];
    return c;
}

- (UIView *)kcCard {
    UIView *c = [[UIView alloc] init];
    c.translatesAutoresizingMaskIntoConstraints = NO;
    [RSGlass rsStyleCard:c radius:22];   // layered glass material (no live UIGlassEffect panel)
    UILabel *h = [RSGlass rsLabel:@"Kernelcache identity" style:RSTextHeadline];
    UILabel *u = [RSGlass rsLabel:@"UUID D31DF1C78E876755F1038A1159C7EB0E" style:RSTextMonoSmall color:[RSGlass rsGood]];
    UILabel *v = [RSGlass rsLabel:@"build 23C5027f В· IOSurface kext 393.2.9 В· slide 0x11798000" style:RSTextMonoSmall color:[RSGlass rsInk2]];
    UILabel *m = [RSGlass rsLabel:@"panic в†” image: instruction-boundary verified; VMв†”file mapping verified" style:RSTextCaption color:[RSGlass rsInk3]];
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:@[h, u, v, m]];
    s.axis = UILayoutConstraintAxisVertical; s.spacing = 6;
    s.translatesAutoresizingMaskIntoConstraints = NO;
    [c addSubview:s];
    [NSLayoutConstraint activateConstraints:@[
        [s.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [s.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [s.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [s.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-14],
    ]];
    return c;
}

- (void)phase:(UIButton *)b {
    @try {
    if ([RSApp() rsIsRunning]) return;
    NSString *phase = b.tag == 1001 ? @"KCE" : b.tag == 1002 ? @"P2" : @"P4";
    [RSGlass rsPress:b];
    [RSApp() rsRunPhase:phase];
    } @catch (NSException *e) {
        AvePost([NSString stringWithFormat:@"[ui] phase threw: %@ / %@", e.name, e.reason]);
    }
}
@end

// ===========================================================================
// 4. RESEARCH HISTORY  (dated, statused вЂ” the real record)
// ===========================================================================
@implementation RSResearchHistoryVC

- (void)loadView {
    [super loadView];
    self.view.backgroundColor = [RSGlass rsCanvas];
    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical; stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-40],
    ]];

    NSArray *items = @[
        @[@(RSStatusConfirmed), @"14.11", @"Aimed write ADDRESS route (Type-4) вЂ” +0x6300 calibration"],
        @[@(RSStatusConfirmed), @"18вЂ“19.11", @"AIMED WRITE measured: 241 / 2801 / 924 words == our value"],
        @[@(RSStatusConfirmed), @"20.11", @"bad_query sandbox escape: live=36, read=8 on 26.2b1}"],
        @[@(RSStatusConfirmed), @"20вЂ“21.11", @"4 kernel panics; one instruction casa x8,x9,[x0+8]; far = x0+8}"],
        @[@(RSStatusConfirmed), @"21.11", @"Registry key is in[1]; KCE escape resolves existing paths only}"],
        @[@(RSStatusConfirmed), @"22.11", @"Kernelcache 23C5027f UUID match; segments/boundaries verified}"],
        @[@(RSStatusExperimental), @"22.11", @"holdGroom reconnect (unit 0: 64 held; unit 1 в†’ lock state)}"],
        @[@(RSStatusExperimental), @"22.11", @"P4 surface dereq: 12 rounds survived, no proof yet}"],
        @[@(RSStatusExperimental), @"22.11", @"IOGPUFamily CVE-2026-64788 present on 26.2b1 (public PoC, A14)}"],
        @[@(RSStatusHypothesis), @"22.11", @"CVE-2025-46285 root LPE вЂ” 32-bit timestamps, both images local}"],
        @[@(RSStatusHypothesis), @"22.11", @"tmpfs setxattr PAC bypass (needs a kernel write first)}"],
        @[@(RSStatusHypothesis), @"22.11", @"AppleKeyStore OOB read в†’ KASLR (needs AKS access)}"],
        @[@(RSStatusFailed), @"20.11", @"43723 MediaRemote: daemon dead to the container}"],
        @[@(RSStatusFailed), @"20.11", @"PoC sel 1000 absent on this build; registry stale-read = plain insert}"],
        @[@(RSStatusFailed), @"20.11", @"All 20 dup out-shapes в†’ BadArgument (no kernel read path)}"],
        @[@(RSStatusFailed), @"20.11", @"OOL complex sends: MACH_SEND_TOO_LARGE in sandbox}"],
    ];
    for (NSArray *it in items) {
        RSResearchStatus st = (RSResearchStatus)[it[0] integerValue];
        UIView *card = [[UIView alloc] init];
        card.translatesAutoresizingMaskIntoConstraints = NO;
        [RSGlass rsStyleCard:card radius:18];
        UIView *pill = [RSGlass rsStatusPill:st];
        UILabel *d = [RSGlass rsLabel:it[1] style:RSTextMonoSmall color:[RSGlass rsInk3]];
        UILabel *t = [RSGlass rsLabel:it[2] style:RSTextBody];
        t.numberOfLines = 2;
        [card addSubview:pill]; [card addSubview:d]; [card addSubview:t];
        [NSLayoutConstraint activateConstraints:@[
            [pill.topAnchor constraintEqualToAnchor:card.topAnchor constant:12],
            [pill.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
            [d.centerYAnchor constraintEqualToAnchor:pill.centerYAnchor],
            [d.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
            [t.topAnchor constraintEqualToAnchor:pill.bottomAnchor constant:6],
            [t.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
            [t.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
            [t.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-12],
        ]];
        [stack addArrangedSubview:card];
    }
    UILabel *note = [RSGlass rsLabel:@"ROOTSTATE NO вЂ” no surface in this app shows ROOTED without a live UID 0 probe."
                               style:RSTextCaption color:[RSGlass rsInk3]];
    note.numberOfLines = 2;
    [stack addArrangedSubview:note];
}
@end

// ===========================================================================
// 5. SETTINGS
// ===========================================================================
@implementation RSSettingsVC

- (void)loadView {
    [super loadView];
    self.view.backgroundColor = [RSGlass rsCanvas];
    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical; stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:-20],
        [stack.widthAnchor constraintEqualToAnchor:scroll.widthAnchor constant:-40],
    ]];

    UIButton *logRow = [RSGlass rsRowWithIcon:@"text.alignleft" title:@"Open log window" detail:@"share / copy" chevron:YES];
    [logRow.heightAnchor constraintEqualToConstant:54].active = YES;
    [logRow addTarget:self action:@selector(showLog) forControlEvents:UIControlEventTouchUpInside];
    UIButton *forensic = [RSGlass rsRowWithIcon:@"lock.doc" title:@"Forensic log file" detail:[RSApp() rsForensicPath] ?: @"вЂ”" chevron:NO];
    [forensic.heightAnchor constraintEqualToConstant:54].active = YES;
    UIButton *endpoint = [RSGlass rsRowWithIcon:@"network" title:@"Log endpoint" detail:@"http://192.168.1.125:8098/log" chevron:NO];
    [endpoint.heightAnchor constraintEqualToConstant:54].active = YES;
    UIButton *autoRow = [RSGlass rsRowWithIcon:@"terminal" title:@"AUTO env" detail:@"chain / name / all / ROOT" chevron:NO];
    [autoRow.heightAnchor constraintEqualToConstant:54].active = YES;
    UIButton *honesty = [RSGlass rsRowWithIcon:@"checkmark.shield" title:@"Honesty policy" detail:@"ROOTSTATE only" chevron:NO];
    [honesty.heightAnchor constraintEqualToConstant:54].active = YES;
    UIButton *about = [RSGlass rsRowWithIcon:@"info.circle" title:@"About" detail:@"RootSuite вЂ” research build" chevron:NO];
    [about.heightAnchor constraintEqualToConstant:54].active = YES;
    for (UIButton *b in @[logRow, forensic, endpoint, autoRow, honesty, about]) {
        [stack addArrangedSubview:b];
    }
    UILabel *note = [RSGlass rsLabel:@"Liquid Glass UI В· built for iOS 26 dark mode В· compact-screen aware В· "
                               @"all module functions preserved" style:RSTextCaption color:[RSGlass rsInk3]];
    note.numberOfLines = 2;
    [stack addArrangedSubview:note];
}

- (void)showLog {
    @try { [RSApp() rsShowLog:nil]; }
    @catch (NSException *e) { AvePost(S(@"[ui] showLog threw: %@ / %@", e.name, e.reason)); }
}
@end