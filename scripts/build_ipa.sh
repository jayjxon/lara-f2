#!/bin/bash
# Build lara for arm64e, package an unsigned .ipa, and apply ldid with
# Config/lara.entitlements. Full xcodebuild output is saved to
# build/xcodebuild.log (uploaded by CI); xcpretty formats the terminal output
# when installed and falls back to raw output otherwise.
set -euo pipefail

BUILD_DIR="$PWD/build"
BUILD_LOG="$BUILD_DIR/xcodebuild.log"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

echo "Build Started!"
echo

XCODEBUILD_ARGS=(
  -project lara.xcodeproj
  -scheme lara
  -configuration Debug
  -sdk iphoneos
  -arch arm64e
  CODE_SIGNING_ALLOWED=NO
  CODE_SIGNING_REQUIRED=NO
  CODE_SIGN_IDENTITY=""
  CODE_SIGN_ENTITLEMENTS="Config/lara.entitlements"
  archive
  -archivePath "$BUILD_DIR/lara.xcarchive"
)

build_status=0
if command -v xcpretty >/dev/null 2>&1; then
  set +e
  xcodebuild "${XCODEBUILD_ARGS[@]}" 2>&1 | tee "$BUILD_LOG" | xcpretty
  pipe_status=("${PIPESTATUS[@]}")
  set -e
  build_status=${pipe_status[0]}
  tee_status=${pipe_status[1]}
else
  set +e
  xcodebuild "${XCODEBUILD_ARGS[@]}" 2>&1 | tee "$BUILD_LOG"
  pipe_status=("${PIPESTATUS[@]}")
  set -e
  build_status=${pipe_status[0]}
  tee_status=${pipe_status[1]}
fi

if [ "$tee_status" -ne 0 ]; then
  echo "ERROR: failed to write build log $BUILD_LOG" >&2
  exit "$tee_status"
fi
if [ "$build_status" -ne 0 ]; then
  echo "ERROR: xcodebuild failed (exit $build_status); full log: $BUILD_LOG" >&2
  # Surface raw compiler errors even when xcpretty formatted the pipeline.
  grep -E "error:|fatal error:|BUILD FAILED" "$BUILD_LOG" >&2 || true
  exit "$build_status"
fi

APP_PATH="$BUILD_DIR/lara.xcarchive/Products/Applications/lara.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Missing app at $APP_PATH"
  exit 1
fi
rm -rf "$BUILD_DIR/Payload"
mkdir -p "$BUILD_DIR/Payload"
cp -R "$APP_PATH" "$BUILD_DIR/Payload/"

plutil -replace UIFileSharingEnabled -bool YES "$BUILD_DIR/Payload/lara.app/Info.plist"

if ! command -v ldid >/dev/null 2>&1; then
  echo "ERROR: ldid not installed. Install with: brew install ldid" >&2
  exit 1
fi
ldid -SConfig/lara.entitlements "$BUILD_DIR/Payload/lara.app/lara"
(cd "$BUILD_DIR" && /usr/bin/zip -qry lara.ipa Payload)

echo
echo "build successful!"
echo "ipa at: build/lara.ipa"
exit 0
