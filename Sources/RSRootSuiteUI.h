// ---------------------------------------------------------------------------
// RSRootSuiteUI — the five Liquid Glass surfaces of RootSuite.
// Everything shown is real: ROOTSTATE comes from RootProbe(), research statuses
// from the measured/dated evidence, module rows from the live module table.
// No surface shows ROOTED without an actual UID 0 confirmation.
// ---------------------------------------------------------------------------
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface RSDashboardVC : UIViewController
@end

@interface RSExploitResearchVC : UIViewController
@end

@interface RSKernelDiagnosticsVC : UIViewController
@end

@interface RSResearchHistoryVC : UIViewController
@end

@interface RSSettingsVC : UIViewController
@end

NS_ASSUME_NONNULL_END