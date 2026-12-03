// ---------------------------------------------------------------------------
// RSGlass — Liquid Glass toolkit for RootSuite (iOS 26 look, built from
// primitives that compile on every SDK: UIBlurEffect + layered translucency +
// specular gradients + hairline strokes + concentric corners + springs).
// Nothing here is decorative-only: every helper is used by the real UI and
// none of it changes module behaviour.
// ---------------------------------------------------------------------------
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, RSResearchStatus) {
    RSStatusConfirmed = 0,   // device-measured
    RSStatusExperimental,    // running / partial
    RSStatusHypothesis,      // researched, unverified
    RSStatusFailed,          // disproven / closed
};

typedef NS_ENUM(NSInteger, RSTextStyle) {
    RSTextLargeTitle = 0, RSTextTitle, RSTextHeadline, RSTextBody,
    RSTextCallout, RSTextCaption, RSTextMono, RSTextMonoSmall
};

typedef NS_ENUM(NSInteger, RSButtonKind) {
    RSButtonPlain = 0,      // glass, white text
    RSButtonAccent,         // filled accent
    RSButtonQuiet,          // low-contrast glass
    RSButtonDanger
};;

@interface RSGlass : NSObject

// palette
+ (UIColor *)rsCanvas;
+ (UIColor *)rsInk;
+ (UIColor *)rsInk2;
+ (UIColor *)rsInk3;
+ (UIColor *)rsAccent;
+ (UIColor *)rsGood;
+ (UIColor *)rsWarn;
+ (UIColor *)rsBad;

// materials
+ (UIBlurEffect *)rsBlurEffect;                     // the ONLY valid type for bar appearance backgroundEffect
+ (UIVisualEffect *)rsGlassEffect;                  // UIGlassEffect (iOS 26+) for our own panels
+ (UIView *)rsPanel;                                 // blurred glass panel
+ (UIView *)rsGlassPanelInCard:(UIView *)card;       // real glass material behind a card's content
+ (void)rsStyleCard:(UIView *)card radius:(CGFloat)r; // overlay + specular + stroke + shadow

// typography
+ (UILabel *)rsLabel:(NSString *)text style:(RSTextStyle)style;
+ (UILabel *)rsLabel:(NSString *)text style:(RSTextStyle)style color:(UIColor *)color;
+ (void)rsSetText:(UILabel *)label style:(RSTextStyle)style;

// controls
+ (UIButton *)rsButton:(NSString *)title kind:(RSButtonKind)kind;
+ (UIButton *)rsRowWithIcon:(NSString *)symbol title:(NSString *)title
                     detail:(NSString *)detail chevron:(BOOL)chevron;
+ (void)rsPress:(UIView *)v;                                    // 0.97 spring scale
+ (void)rsSpring:(CGFloat)duration damping:(CGFloat)damping animations:(void (^)(void))animations
      completion:(void (^)(BOOL finished))completion;
+ (void)rsFadeIn:(UIView *)v delay:(CGFloat)delay;

// status
+ (UIColor *)rsStatusColor:(RSResearchStatus)st;
+ (NSString *)rsStatusName:(RSResearchStatus)st;
+ (UIView *)rsStatusPill:(RSResearchStatus)st;

// tab bar (glass)
+ (void)rsStyleTabBar:(UITabBar *)bar;
+ (void)rsStyleNavBar:(UINavigationBar *)bar;

@end

NS_ASSUME_NONNULL_END