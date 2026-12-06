#!/bin/sh
# RootSuite вЂ” one app, every root path, selectable.
# Cross-compiled with clang for arm64 iOS exactly like the previous working app
# (no Xcode project needed, so the build is reproducible on a CI macOS runner).
set -e
set -x          # trace: the CI log will name the exact command that exits non-zero
cd "$(dirname "$0")/.."
APP=RootSuite
BUNDLE=ask.polunoch.ave2trigger.5G33ZSZ4G5   # the only id the Sideloadly profile covers
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT=out
mkdir -p "$OUT/Payload/$APP.app/Frameworks"

clang -isysroot "$SDK" -target arm64-apple-ios15.0 -O1 \
  -framework UIKit -framework Foundation -framework WebKit -framework JavaScriptCore -framework CoreGraphics -framework ImageIO -framework QuartzCore -framework QuickLook \
  -framework IOSurface -framework IOKit -framework CoreServices -framework Metal -framework CoreVideo -framework Security \
  Sources/main.m Sources/AppDelegate.m Sources/Modules.m Sources/QS27.m Sources/Root.m Sources/WebKitProbes.m Sources/WorseQuery.m Sources/RootPaths.m Sources/RootPaths2.m Sources/LastMile.m Sources/KernelPaths.m Sources/CGShading.m Sources/CVE86950.m Sources/MediaRemoteDD.m Sources/Shading5Force.m Sources/Scribble.m Sources/Unified.m Sources/IsurfUAF.m Sources/QuickLookTrigger.m Sources/AimViaQL.m Sources/RSGlass.m Sources/RSRootSuiteUI.m \
  -o "$OUT/Payload/$APP.app/$APP"

cp Resources/Info.plist        "$OUT/Payload/$APP.app/"
# NOT Resources/entitlements.plist: that file carries Xcode build-setting
# variables ("$(AppIdentifierPrefix)$(CFBundleIdentifier)") that nothing ever
# expands here, so shipping it put a literal "$(AppIdentifierPrefix)$(CFBundle-
# Identifier)" application-identifier into the bundle.  A signer that honours it
# produces a signature whose entitlements do not match the profile, and iOS
# refuses the launch with "invalid code signature, inadequate entitlements".
# The signing entitlements come from the provisioning profile instead.
cp Resources/*.js              "$OUT/Payload/$APP.app/"    # the JSC scripts, loaded at run time
cp Resources/*.pdf             "$OUT/Payload/$APP.app/"    # CG Type-5 shading oracle PDFs (CVE-2026-112611)
cp Resources/libexports.dylib  "$OUT/Payload/$APP.app/" 2>/dev/null || true
cp Resources/libclient.dylib   "$OUT/Payload/$APP.app/" 2>/dev/null || true
cp Resources/Frameworks/libmalformed.dylib "$OUT/Payload/$APP.app/Frameworks/" 2>/dev/null || true

# ad-hoc signature over everything (Sideloadly re-signs on install anyway)
codesign -s - --force "$OUT/Payload/$APP.app/libexports.dylib" 2>/dev/null || true
codesign -s - --force "$OUT/Payload/$APP.app/libclient.dylib" 2>/dev/null || true
codesign -s - --force --no-strict "$OUT/Payload/$APP.app/Frameworks/libmalformed.dylib" 2>/dev/null || true
codesign -s - --force --entitlements Resources/entitlements.plist "$OUT/Payload/$APP.app/$APP" 2>/dev/null \
  || codesign -s - --force "$OUT/Payload/$APP.app/$APP"

rm -f "$OUT/$APP.ipa"
(cd "$OUT" && zip -qr "$APP.ipa" Payload)
echo "built: $OUT/$APP.ipa ($(du -h "$OUT/$APP.ipa" | cut -f1))"


