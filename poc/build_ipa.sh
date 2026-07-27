#!/usr/bin/env bash
#
# build_ipa.sh — build NECPRace.app and pack an unsigned .ipa for AltStore sideload.
#
# No .xcodeproj needed: uses xcrun directly. Designed to run on:
#   - the GitHub Actions macos-latest runner (see ../.github/workflows/build.yml)
#   - any Mac with Xcode + the iOS SDK installed
#
# Output: dist/NECPRace.ipa  (unsigned; AltStore signs it with your Apple ID)
#
# NOTE on signing: this script deliberately produces an UNSIGNED ipa. AltStore's
# entire job is to re-sign with the user's developer cert on the PC. Do NOT try
# to codesign here unless you are building for a jailbroken device with ldid.
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="NECPRace"
BUNDLE_ID="com.research.necp.race"
SDK="${SDK:-iphoneos}"
CONFIGURATION="${CONFIGURATION:-Release}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"

# --- locate toolchain ----------------------------------------------------------
CLANG=$(xcrun -f clang)
SDK_PATH=$(xcrun --sdk "$SDK" --show-sdk-path)
echo "[i] clang     : $CLANG"
echo "[i] sdk       : $SDK_PATH"

mkdir -p "$BUILD_DIR" "$DIST_DIR"

# --- compile sources -----------------------------------------------------------
# main.m + necp_race_trigger.c -> ARM64 binary, link against UIKit/Foundation.
SOURCES=(
    "$ROOT/app/main.m"
    "$ROOT/necp_race_trigger.c"
)

echo "[i] compiling..."
"$CLANG" \
    -target arm64-apple-ios17.0 \
    -isysroot "$SDK_PATH" \
    -I "$ROOT" \
    -F "$SDK_PATH/System/Library/Frameworks" \
    -framework UIKit -framework Foundation \
    -weak_framework OSLog \
    -fobjc-arc \
    -O2 \
    -Wall -Wextra \
    -Wno-deprecated-declarations \
    -o "$BUILD_DIR/$APP_NAME" \
    "${SOURCES[@]}"

# --- assemble .app bundle ------------------------------------------------------
APP_BUNDLE="$BUILD_DIR/$APP_NAME.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE"

cp "$BUILD_DIR/$APP_NAME" "$APP_BUNDLE/$APP_NAME"
cp "$ROOT/app/Info.plist" "$APP_BUNDLE/Info.plist"

# Generate an _empty_ provisioning profile slot so AltStore's resigner is happy.
# AltStore overwrites this with the real one; we just need the structure.
touch "$APP_BUNDLE/embedded.mobileprovision"

# --- pack .ipa -----------------------------------------------------------------
# Standard Payload/<bundle>.app layout that AltStore / Apple Conductor expects.
IPA_STAGING="$BUILD_DIR/ipa_staging"
rm -rf "$IPA_STAGING"
mkdir -p "$IPA_STAGING/Payload"
cp -R "$APP_BUNDLE" "$IPA_STAGING/Payload/"

IPA_PATH="$DIST_DIR/$APP_NAME.ipa"
rm -f "$IPA_PATH"
( cd "$IPA_STAGING" && zip -qry "$IPA_PATH" Payload )

echo "[ok] unsigned IPA: $IPA_PATH"
ls -la "$IPA_PATH"
