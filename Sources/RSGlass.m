// ---------------------------------------------------------------------------
// RSGlass.m — implementation.  The Liquid Glass read comes from layering:
//   1. blur material (systemUltraThin / systemChrome)
//   2. translucent white fill (alpha by elevation)
//   3. top specular gradient (white 22% → transparent, 30% of the height)
//   4. bottom edge light (white 8% hairline)
//   5. concentric stroke (white 16%)
//   6. soft deep shadow (black 45%, radius 18, y 8)
// Springs use UIView spring with damping 0.78–0.9; press uses scale 0.965.
// ---------------------------------------------------------------------------
#import "RSGlass.h"
#import <QuartzCore/QuartzCore.h>

@implementation RSGlass

+ (UIColor *)rsCanvas {
    // deep, slightly blue-tinted black (iOS 26 dark base)
    return [UIColor colorWithRed:0.035 green:0.039 blue:0.055 alpha:1.0];
}
+ (UIColor *)rsInk    { return [UIColor colorWithWhite:0.98 alpha:1.0]; }
+ (UIColor *)rsInk2   { return [UIColor colorWithWhite:0.72 alpha:1.0]; }
+ (UIColor *)rsInk3   { return [UIColor colorWithWhite:0.48 alpha:1.0]; }
+ (UIColor *)rsAccent { return [UIColor colorWithRed:0.38 green:0.55 blue:1.00 alpha:1.0]; }
+ (UIColor *)rsGood   { return [UIColor colorWithRed:0.20 green:0.85 blue:0.45 alpha:1.0]; }
+ (UIColor *)rsWarn   { return [UIColor colorWithRed:1.00 green:0.72 blue:0.25 alpha:1.0]; }
+ (UIColor *)rsBad    { return [UIColor colorWithRed:1.00 green:0.32 blue:0.38 alpha:1.0]; }

+ (UIBlurEffect *)rsBlurEffect {
    // UIBlurEffect is the ONLY valid type for UINavigationBarAppearance /
    // UITabBarAppearance backgroundEffect (UIBlurEffect *) - a UIGlassEffect
    // assigned there is a class-cluster violation and crashes UIKit at the
    // first layout pass.
    if (@available(iOS 13.0, *)) {
        return [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemChromeMaterial];
    }
    return [UIBlurEffect effectWithStyle:UIBlurEffectStyleLight];
}

// The Liquid Glass material for our own panels: UIGlassEffect (iOS 26+) inside
// a UIVisualEffectView - the documented way - with a blur fallback.
+ (UIVisualEffect *)rsGlassEffect {
    Class glass = NSClassFromString(@"UIGlassEffect");
    if (glass) {
        // initWithStyle: takes an NSInteger: pass the literal 0
        // (UIGlassEffectStyleRegular).  performSelector:withObject: would pass
        // the NSNumber POINTER as the integer and corrupt the style, and plain
        // -init is not guaranteed by the cluster.
        if ([glass instancesRespondToSelector:@selector(initWithStyle:)]) {
            id e = [[glass alloc] initWithStyle:0];
            if (e) return (UIVisualEffect *)e;
        }
    }
    return [self rsBlurEffect];
}

+ (UIView *)rsPanel {
    UIVisualEffectView *v = [[UIVisualEffectView alloc] initWithEffect:[self rsBlurEffect]];
    v.translatesAutoresizingMaskIntoConstraints = NO;
    v.layer.cornerCurve = kCACornerCurveContinuous;
    return v;
}

// A glass PANEL: the real UIGlassEffect material behind translucent content.
+ (UIView *)rsGlassPanelInCard:(UIView *)card {
    if (!card) return nil;
    UIVisualEffectView *g = [[UIVisualEffectView alloc] initWithEffect:[self rsGlassEffect]];
    g.translatesAutoresizingMaskIntoConstraints = NO;
    g.layer.cornerCurve = kCACornerCurveContinuous;
    g.layer.cornerRadius = card.layer.cornerRadius;
    g.layer.masksToBounds = YES;
    [card insertSubview:g atIndex:0];
    [NSLayoutConstraint activateConstraints:@[
        [g.topAnchor constraintEqualToAnchor:card.topAnchor],
        [g.leadingAnchor constraintEqualToAnchor:card.leadingAnchor],
        [g.trailingAnchor constraintEqualToAnchor:card.trailingAnchor],
        [g.bottomAnchor constraintEqualToAnchor:card.bottomAnchor],
    ]];
    return g;
}

+ (void)rsStyleCard:(UIView *)card radius:(CGFloat)r {
    if (!card) return;
    card.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.055];
    card.layer.cornerRadius = r;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.layer.borderWidth = 0.6;
    card.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;

    // top specular
    CAGradientLayer *spec = [CAGradientLayer layer];
    spec.colors = @[(id)[UIColor colorWithWhite:1.0 alpha:0.20].CGColor,
                    (id)[UIColor colorWithWhite:1.0 alpha:0.0].CGColor];
    spec.startPoint = CGPointMake(0.5, 0.0);
    spec.endPoint = CGPointMake(0.5, 1.0);
    spec.locations = @[@0.0, @0.30];
    spec.cornerRadius = r;
    spec.frame = CGRectMake(0, 0, CGRectGetWidth(card.bounds) ?: 100,
                            MAX(1.0, CGRectGetHeight(card.bounds) * 0.30));
    [card.layer insertSublayer:spec atIndex:0];
    card.layer.masksToBounds = NO;

    // depth shadow
    card.layer.shadowColor = [UIColor blackColor].CGColor;
    card.layer.shadowOpacity = 0.45;
    card.layer.shadowRadius = 18;
    card.layer.shadowOffset = CGSizeMake(0, 8);

    // a tag so we can re-layout the specular later
    spec.name = @"rsSpecular";
}

+ (void)rsLayoutSpecular:(UIView *)card {
    for (CALayer *l in card.layer.sublayers) {
        if ([l.name isEqualToString:@"rsSpecular"]) {
            l.frame = CGRectMake(0, 0, CGRectGetWidth(card.bounds),
                                 MAX(1.0, CGRectGetHeight(card.bounds) * 0.30));
            l.cornerRadius = card.layer.cornerRadius;
        }
    }
}

+ (UIFont *)rsFont:(RSTextStyle)style {
    switch (style) {
        case RSTextLargeTitle: return [UIFont systemFontOfSize:28 weight:UIFontWeightBold];
        case RSTextTitle:      return [UIFont systemFontOfSize:20 weight:UIFontWeightSemibold];
        case RSTextHeadline:   return [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
        case RSTextBody:       return [UIFont systemFontOfSize:15 weight:UIFontWeightRegular];
        case RSTextCallout:    return [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
        case RSTextCaption:    return [UIFont systemFontOfSize:11 weight:UIFontWeightRegular];
        case RSTextMono:       return [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightMedium];
        case RSTextMonoSmall:  return [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    }
    return [UIFont systemFontOfSize:15];
}

+ (void)rsSetText:(UILabel *)label style:(RSTextStyle)style {
    label.font = [self rsFont:style];
    if (!label.textColor) label.textColor = [self rsInk];
    label.adjustsFontForContentSizeCategory = YES;
}

+ (UILabel *)rsLabel:(NSString *)text style:(RSTextStyle)style {
    return [self rsLabel:text style:style color:nil];
}

+ (UILabel *)rsLabel:(NSString *)text style:(RSTextStyle)style color:(UIColor *)color {
    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = text ?: @"";
    [self rsSetText:l style:style];
    l.textColor = color ?: [self rsInk];
    l.numberOfLines = 1;
    return l;
}

+ (UIButton *)rsButton:(NSString *)title kind:(RSButtonKind)kind {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    b.layer.cornerRadius = 16;
    b.layer.cornerCurve = kCACornerCurveContinuous;
    b.layer.masksToBounds = NO;
    [b setTitle:title ?: @"" forState:UIControlStateNormal];
    switch (kind) {
        case RSButtonAccent:
            b.backgroundColor = [self rsAccent];
            [b setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
            b.layer.shadowColor = [self rsAccent].CGColor;
            b.layer.shadowOpacity = 0.35; b.layer.shadowRadius = 16;
            b.layer.shadowOffset = CGSizeMake(0, 8);
            break;
        case RSButtonDanger:
            b.backgroundColor = [self rsBad];
            [b setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
            break;
        case RSButtonQuiet:
            [self rsStyleCard:b radius:16];
            [b setTitleColor:[self rsInk2] forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
            break;
        default:
            [self rsStyleCard:b radius:16];
            [b setTitleColor:[self rsInk] forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
            break;
    }
    [b addTarget:self action:@selector(rsPress:) forControlEvents:UIControlEventTouchDown];
    [b addTarget:self action:@selector(rsRelease:)
        forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    return b;
}

+ (void)rsPress:(UIView *)v {
    if (!v) return;
    [UIView animateWithDuration:0.12 delay:0 options:UIViewAnimationOptionCurveEaseOut animations:^{
        v.transform = CGAffineTransformMakeScale(0.965, 0.965);
    } completion:nil];
}
+ (void)rsRelease:(UIView *)v {
    if (!v) return;
    [UIView animateWithDuration:0.32 delay:0 usingSpringWithDamping:0.62
        initialSpringVelocity:0.5 options:UIViewAnimationOptionCurveEaseOut animations:^{
        v.transform = CGAffineTransformIdentity;
    } completion:nil];
}

+ (UIButton *)rsRowWithIcon:(NSString *)symbol title:(NSString *)title
                     detail:(NSString *)detail chevron:(BOOL)chevron {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    [self rsStyleCard:b radius:16];
    b.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    b.titleLabel.numberOfLines = 1;
    b.titleEdgeInsets = UIEdgeInsetsMake(0, 46, 0, 0);
    [b setTitle:title ?: @"" forState:UIControlStateNormal];
    [b setTitleColor:[self rsInk] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];

    if (symbol.length) {
        UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration
            configurationWithPointSize:14 weight:UIImageSymbolWeightMedium];
        UIImage *img = [UIImage systemImageNamed:symbol withConfiguration:cfg];
        UIImageView *iv = [[UIImageView alloc] initWithImage:img];
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        iv.tintColor = [self rsAccent];
        iv.contentMode = UIViewContentModeScaleAspectFit;
        iv.userInteractionEnabled = NO;
        [b addSubview:iv];
        [NSLayoutConstraint activateConstraints:@[
            [iv.leadingAnchor constraintEqualToAnchor:b.leadingAnchor constant:16],
            [iv.centerYAnchor constraintEqualToAnchor:b.centerYAnchor],
            [iv.widthAnchor constraintEqualToConstant:22], [iv.heightAnchor constraintEqualToConstant:22],
        ]];
    }
    if (detail.length) {
        UILabel *d = [self rsLabel:detail style:RSTextCaption color:[self rsInk3]];
        d.textAlignment = NSTextAlignmentRight;
        d.userInteractionEnabled = NO;
        d.tag = 4242;                       // a real tag: viewWithTag:0 returns an arbitrary subview
        [b addSubview:d];
        [NSLayoutConstraint activateConstraints:@[
            [d.trailingAnchor constraintEqualToAnchor:b.trailingAnchor constant:-16],
            [d.centerYAnchor constraintEqualToAnchor:b.centerYAnchor],
            [d.leadingAnchor constraintGreaterThanOrEqualToAnchor:b.titleLabel.trailingAnchor constant:8],
        ]];
    }
    if (chevron) {
        UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration
            configurationWithPointSize:16 weight:UIImageSymbolWeightRegular];
        UIImageView *cv = [[UIImageView alloc] initWithImage:[UIImage
            systemImageNamed:@"chevron.right" withConfiguration:cfg]];
        cv.translatesAutoresizingMaskIntoConstraints = NO;
        cv.tintColor = [UIColor colorWithWhite:0.45 alpha:1];
        cv.userInteractionEnabled = NO;
        cv.tag = 4243;
        [b addSubview:cv];
        NSLayoutAnchor *right = (detail.length ? [b viewWithTag:4242].trailingAnchor
                                              : b.trailingAnchor);
        [NSLayoutConstraint activateConstraints:@[
            [cv.trailingAnchor constraintEqualToAnchor:right
                                             constant:detail.length ? -12 : -16],
            [cv.centerYAnchor constraintEqualToAnchor:b.centerYAnchor],
        ]];
    }
    [b addTarget:self action:@selector(rsPress:) forControlEvents:UIControlEventTouchDown];
    [b addTarget:self action:@selector(rsRelease:) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    return b;
}

+ (void)rsSpring:(CGFloat)duration damping:(CGFloat)damping animations:(void (^)(void))animations
      completion:(void (^)(BOOL finished))completion {
    [UIView animateWithDuration:duration delay:0 usingSpringWithDamping:damping
        initialSpringVelocity:0 options:UIViewAnimationOptionCurveEaseOut
        animations:animations completion:completion];
}

+ (void)rsFadeIn:(UIView *)v delay:(CGFloat)delay {
    if (!v) return;
    v.alpha = 0;
    v.transform = CGAffineTransformMakeTranslation(0, 10);
    [UIView animateWithDuration:0.4 delay:delay usingSpringWithDamping:0.85
        initialSpringVelocity:0 animations:^{
        v.alpha = 1; v.transform = CGAffineTransformIdentity;
    } completion:nil];
}

+ (UIColor *)rsStatusColor:(RSResearchStatus)st {
    switch (st) {
        case RSStatusConfirmed:    return [self rsGood];
        case RSStatusExperimental: return [self rsAccent];
        case RSStatusHypothesis:   return [self rsWarn];
        case RSStatusFailed:       return [self rsBad];
    }
    return [self rsInk2];
}
+ (NSString *)rsStatusName:(RSResearchStatus)st {
    switch (st) {
        case RSStatusConfirmed:    return @"CONFIRMED";
        case RSStatusExperimental: return @"EXPERIMENTAL";
        case RSStatusHypothesis:   return @"HYPOTHESIS";
        case RSStatusFailed:       return @"FAILED";
    }
    return @"UNKNOWN";
}

+ (UIView *)rsStatusPill:(RSResearchStatus)st {
    UILabel *l = [self rsLabel:[self rsStatusName:st] style:RSTextCaption
                         color:[self rsStatusColor:st]];
    l.textAlignment = NSTextAlignmentCenter;
    UIView *p = [[UIView alloc] initWithFrame:CGRectZero];
    p.translatesAutoresizingMaskIntoConstraints = NO;
    p.backgroundColor = [[self rsStatusColor:st] colorWithAlphaComponent:0.14];
    p.layer.cornerRadius = 7; p.layer.cornerCurve = kCACornerCurveContinuous;
    p.layer.borderWidth = 0.5;
    p.layer.borderColor = [[self rsStatusColor:st] colorWithAlphaComponent:0.45].CGColor;
    [p addSubview:l];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    [NSLayoutConstraint activateConstraints:@[
        [l.centerYAnchor constraintEqualToAnchor:p.centerYAnchor],
        [l.leadingAnchor constraintEqualToAnchor:p.leadingAnchor constant:7],
        [l.trailingAnchor constraintEqualToAnchor:p.trailingAnchor constant:-7],
        [l.topAnchor constraintEqualToAnchor:p.topAnchor constant:2],
        [l.bottomAnchor constraintEqualToAnchor:p.bottomAnchor constant:-2],
    ]];
    return p;
}

+ (void)rsStyleTabBar:(UITabBar *)bar {
    if (!bar) return;
    UIVisualEffectView *g = [[UIVisualEffectView alloc] initWithEffect:[self rsBlurEffect]];
    g.translatesAutoresizingMaskIntoConstraints = NO;
    g.frame = bar.bounds;
    g.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [bar insertSubview:g atIndex:0];
    bar.tintColor = [self rsAccent];
    bar.unselectedItemTintColor = [UIColor colorWithWhite:0.45 alpha:1];
    if (@available(iOS 13.0, *)) {
        bar.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    }
    UITabBarAppearance *ap = [UITabBarAppearance new];
    [ap configureWithTransparentBackground];
    ap.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.03];
    ap.backgroundEffect = [self rsBlurEffect];
    ap.stackedLayoutAppearance.normal.titleTextAttributes = @{
        NSFontAttributeName : [UIFont systemFontOfSize:10 weight:UIFontWeightMedium],
        NSForegroundColorAttributeName : [UIColor colorWithWhite:0.45 alpha:1]};
    ap.stackedLayoutAppearance.selected.titleTextAttributes = @{
        NSFontAttributeName : [UIFont systemFontOfSize:10 weight:UIFontWeightSemibold],
        NSForegroundColorAttributeName : [self rsAccent]};
    bar.standardAppearance = ap;
    if (@available(iOS 15.0, *)) bar.scrollEdgeAppearance = ap;
    bar.layer.borderWidth = 0.5;
    bar.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.10].CGColor;
}

+ (void)rsStyleNavBar:(UINavigationBar *)bar {
    if (!bar) return;
    UINavigationBarAppearance *ap = [UINavigationBarAppearance new];
    [ap configureWithTransparentBackground];
    ap.backgroundEffect = [self rsBlurEffect];
    ap.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.02];
    ap.titleTextAttributes = @{
        NSFontAttributeName : [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold],
        NSForegroundColorAttributeName : [self rsInk]};
    ap.largeTitleTextAttributes = @{
        NSFontAttributeName : [UIFont systemFontOfSize:28 weight:UIFontWeightBold],
        NSForegroundColorAttributeName : [self rsInk]};
    bar.standardAppearance = ap;
    if (@available(iOS 13.0, *)) {
        bar.compactAppearance = ap;
        if (@available(iOS 15.0, *)) bar.scrollEdgeAppearance = ap;
        bar.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    }
    bar.tintColor = [self rsAccent];
    bar.layer.borderWidth = 0.5;
    bar.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.08].CGColor;
}

@end