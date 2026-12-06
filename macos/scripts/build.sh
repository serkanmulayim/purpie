#!/usr/bin/env bash
# Builds Purpie for the Mac. The Mac app is the iOS app (../ios) built with Mac Catalyst, so there is no second
# copy of the code here. Needs Xcode, xcodegen and your Apple team in ios/Config/Local.xcconfig (the Keychain,
# which holds the device keys, needs a signed app with a provisioning profile: Xcode makes one when it is signed in
# with that team).
#
#   macos/scripts/build.sh              # builds macos/build/Purpie.app
#   macos/scripts/build.sh --install    # and copies it to /Applications
set -euo pipefail

MAC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IOS="$MAC/../ios"

# Spotlight skips a folder with this file: otherwise every built copy shows up as another "Purpie".
mkdir -p "$MAC/build" && touch "$MAC/build/.metadata_never_index"

cd "$IOS"
xcodegen generate --quiet
xcodebuild -project Purpie.xcodeproj -scheme Purpie -configuration Release \
    -destination 'platform=macOS,variant=Mac Catalyst' -derivedDataPath "$MAC/build/dd" \
    -disableAutomaticPackageResolution -allowProvisioningUpdates build 2>&1 | grep -E "error:|BUILD (SUCCEEDED|FAILED)"

# A fresh copy next to the build files, so the path does not depend on Xcode's folder names.
rm -rf "$MAC/build/Purpie.app"
cp -R "$MAC/build/dd/Build/Products/Release-maccatalyst/Purpie.app" "$MAC/build/Purpie.app"
echo "Built $MAC/build/Purpie.app"

if [ "${1:-}" = "--install" ]; then
    rm -rf /Applications/Purpie.app
    cp -R "$MAC/build/Purpie.app" /Applications/Purpie.app
    echo "Installed /Applications/Purpie.app"
    # Only the installed app stays: every other copy would be one more "Purpie" in Spotlight.
    rm -rf "$MAC/build/Purpie.app" "$MAC/build/dd/Build/Products"
fi
