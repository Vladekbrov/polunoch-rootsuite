// ---------------------------------------------------------------------------
// QuickLookTrigger.m — hand the proven crasher to the SYSTEM QuickLook.
//
// Why this module exists: CVE-2026-112611 fired 18 times on this device
// (iPhone16,1 / 24A5380h), and every one of those reports names
// procName = QuickLookUIExtension, not our app:
//
//   bug_type: 309  EXC_BAD_ACCESS (SIGSEGV)
//   subtype:  KERN_INVALID_ADDRESS at 0x3ff000000000001c
//   procName: QuickLookUIExtension
//     cg_shading_type5_draw -> CGShadingDrawInContextDelegate -> ripc_DrawShading
//
// Rendering the same PDF in-process (CGShading.m, CGBitmapContextCreate) is a
// DIFFERENT code path with a different stack frame, and on 24A5380h every
// in-process oracle returns clean ("CG battery complete: every oracle returned
// without a fault").  The bug lives in the EXTENSION's frame.
//
// So: copy the crasher into Documents (a real file URL, not bundle bytes) and
// present it through QLPreviewController.  UIKit then routes the render to
// QuickLookUIExtension — the exact process that crashed — and the app survives
// to read the result, because the extension is a separate process.
// ---------------------------------------------------------------------------
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <QuickLook/QuickLook.h>
#import "Modules.h"
#import "AppDelegate.h"
#import "Util.h"

// Minimal QLPreviewItem (a plain NSObject with the one required property).
//
// The class is RS-prefixed, NOT "QLItem".  iOS ships its own QLItem inside
// /System/Library/PrivateFrameworks/QuickLookUICore.framework, and defining a
// second class with that name makes the runtime register both under one key.
// Every single run of this app logged:
//
//   objc: Class QLItem is implemented in both .../QuickLookUICore and
//         .../RootSuite.app/RootSuite. This may cause spurious casting failures
//         and mysterious crashes. One of the duplicates must be removed or
//         renamed.
//
// and every single run also crash-looped at boot with SIGSEGV
// (si_code=2, fixed pc=0x2abfb9da4, fixed lr=0x1950b9d48, identical fault
// addresses across runs) eight times before one launch got through.  A
// duplicate class name is exactly the documented cause of that, and it had been
// sitting in the build the whole time, quietly poisoning every measurement
// taken with this binary.
@interface RSQuickLookItem : NSObject <QLPreviewItem>
@property (nonatomic, strong) NSURL *url;
- (instancetype)initWithURL:(NSURL *)u;
@end

@implementation RSQuickLookItem
- (instancetype)initWithURL:(NSURL *)u {
    if ((self = [super init])) _url = u;
    return self;
}
- (NSURL *)previewItemURL { return _url; }
@end

// Minimal data source.  Retained by the controller while it is alive.
@interface QLSrc : NSObject <QLPreviewControllerDataSource>
@property (nonatomic, strong) NSURL *url;
@end

@implementation QLSrc
- (NSInteger)numberOfPreviewItemsInPreviewController:(QLPreviewController *)c { return 1; }
- (id<QLPreviewItem>)previewController:(QLPreviewController *)c previewItemAtIndex:(NSInteger)i {
    return [[RSQuickLookItem alloc] initWithURL:self.url];
}
@end

NSString *ModQuickLookCrasher(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"QuickLook trigger: hand crash_shading_type5.pdf to the SYSTEM QuickLook\n"];
    [out appendString:@"(the extension process is what crashed 18 times on 24A5380h)\n"];

    NSString *name = @"crash_shading_type5.pdf";
    NSString *src = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:name];
    if (![[NSFileManager defaultManager] fileExistsAtPath:src]) {
        [out appendString:[NSString stringWithFormat:@"%@ not in the bundle\n", name]];
        return out;
    }

    // A real file URL outside the bundle: QLPreviewController previews items,
    // and a bundle path is not a valid preview item location.
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                          NSUserDomainMask, YES) firstObject];
    NSString *dst = [docs stringByAppendingPathComponent:name];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:dst error:nil];
    NSError *err = nil;
    if (![fm copyItemAtPath:src toPath:dst error:&err]) {
        [out appendString:[NSString stringWithFormat:@"copy to Documents failed: %@\n",
                           err.localizedDescription ?: @"?"]];
        return out;
    }
    NSURL *url = [NSURL fileURLWithPath:dst];
    [out appendString:[NSString stringWithFormat:@"staged: %@ (%llu bytes)\n", dst,
                       (unsigned long long)[fm attributesOfItemAtPath:dst error:nil].fileSize]];

    // Present on the MAIN thread: QLPreviewController is UIKit.
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            UIViewController *host = [UIApplication sharedApplication].keyWindow.rootViewController;
            if (!host) { AvePost(@"QL: no host view controller"); return; }
            // A stale preview from the PREVIOUS app instance is still on screen
            // (dvt launch --kill-existing kills the app, not its presented
            // controller).  Presenting on top of it does nothing, so every run
            // after the first used to be a silent no-op.  Dismiss first.
            if (host.presentedViewController) {
                [host dismissViewControllerAnimated:NO completion:^{
                    QLPreviewController *ql2 = [[QLPreviewController alloc] init];
                    QLSrc *src2 = [[QLSrc alloc] init];
                    src2.url = url;
                    ql2.dataSource = src2;
                    ql2.modalPresentationStyle = UIModalPresentationFullScreen;
                    [host presentViewController:ql2 animated:YES completion:^{
                        AvePost(@"QL: presented crash_shading_type5.pdf - the extension renders it now");
                    }];
                }];
                return;
            }
            QLPreviewController *ql = [[QLPreviewController alloc] init];
            QLSrc *src = [[QLSrc alloc] init];
            src.url = url;
            ql.dataSource = src;          // retained by the controller
            ql.modalPresentationStyle = UIModalPresentationFullScreen;
            [host presentViewController:ql animated:YES completion:^{
                AvePost(@"QL: presented crash_shading_type5.pdf - the extension renders it now");
            }];
        } @catch (NSException *e) {
            AvePost([NSString stringWithFormat:@"QL threw: %@ / %@", e.name, e.reason]);
        }
    });
    [out appendString:@"QLPreviewController presented - watch the console for the extension\n"];
    [out appendString:@"receipt (SIGSEGV in cg_shading_type5_draw) and for the app's own survival\n"];
    return out;
}

// Second route: the SHARE SHEET.  UIActivityViewController builds its preview
// through QuickLookUIExtension, which is the process that produced all 18 crash
// reports.  A sheet is also the path a real user takes, so it exercises the same
// extension entry the crash reports came from.
NSString *ModQuickLookShareSheet(void) {
    NSString *name = @"crash_shading_type5.pdf";
    NSString *src = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:name];
    if (![[NSFileManager defaultManager] fileExistsAtPath:src])
        return [NSString stringWithFormat:@"%@ not in the bundle", name];

    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                          NSUserDomainMask, YES) firstObject];
    NSString *dst = [docs stringByAppendingPathComponent:name];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:dst error:nil];
    NSError *err = nil;
    if (![fm copyItemAtPath:src toPath:dst error:&err])
        return [NSString stringWithFormat:@"copy failed: %@", err.localizedDescription ?: @"?"];

    NSURL *url = [NSURL fileURLWithPath:dst];
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            UIViewController *host = [UIApplication sharedApplication].keyWindow.rootViewController;
            if (!host) { AvePost(@"SHARE: no host view controller"); return; }
            if (host.presentedViewController) { AvePost(@"SHARE: already presenting"); return; }
            UIActivityViewController *av =
                [[UIActivityViewController alloc] initWithActivityItems:@[url]
                                                  applicationActivities:nil];
            // iPad needs a popover source; harmless on iPhone.
            av.popoverPresentationController.sourceView = host.view;
            av.popoverPresentationController.sourceRect =
                CGRectMake(CGRectGetMidX(host.view.bounds), CGRectGetMidY(host.view.bounds), 1, 1);
            [host presentViewController:av animated:YES completion:^{
                AvePost(@"SHARE: sheet up - QuickLookUIExtension is generating the preview");
            }];
        } @catch (NSException *e) {
            AvePost([NSString stringWithFormat:@"SHARE threw: %@ / %@", e.name, e.reason]);
        }
    });
    return @"share sheet presented - QuickLookUIExtension generates the preview";
}