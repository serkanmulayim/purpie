#!/usr/bin/env bash
# Runs Purpie's UI test against a real Sealwing: a server with keys per profile. Builds Sealwing from its checkout,
# sets it up in a fresh home with two profiles and an echo model (echo_model.py), makes one pairing code and runs the
# one test of SealwingFlowTest (Android) or SealwingFlowTests (iOS, Mac). When Sealwing's log shows the test's first
# message in both profiles, this script rotates the key of home and adds a profile, as on the server machine; the
# test waits for that profile and goes on. Everything is stopped at the end.
#
#   shared/scripts/sealwing_e2e.sh android     # the running emulator (ANDROID_SERIAL picks one of several)
#   shared/scripts/sealwing_e2e.sh ios         # iPad simulator (DEVICE="iPhone 17" for another)
#   shared/scripts/sealwing_e2e.sh mac         # the Mac app: uses this Mac's keyboard and pointer while it runs
#   SEALWING_DIR=… shared/scripts/sealwing_e2e.sh ios   # another Sealwing checkout
set -euo pipefail

PLATFORM="${1:?android, ios or mac}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SEALWING_DIR="${SEALWING_DIR:-$REPO/../sealwing}"
PORT="${PORT:-8798}" # not 8790 or 8797: the Sealish tests use those
MODEL_PORT="${MODEL_PORT:-8799}"
case "$PLATFORM" in
    android) WORK="${WORK:-$REPO/android/build/sealwing-e2e}" ;;
    ios | mac) WORK="${WORK:-$REPO/ios/build/sealwing-e2e}" ;;
    *) echo "Unknown platform $PLATFORM (android, ios or mac)." >&2; exit 2 ;;
esac
rm -rf "$WORK"
mkdir -p "$WORK"
[ "$PLATFORM" = android ] || touch "$REPO/ios/build/.metadata_never_index" # Spotlight skips the built copies of the app

for port in "$PORT" "$MODEL_PORT"; do
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 && { echo "Port $port is in use (set PORT or MODEL_PORT)." >&2; exit 1; }
done

# Sealwing, built from its checkout (quick when it is current). rustup's cargo is not on every PATH.
[ -d "$SEALWING_DIR" ] || { echo "No Sealwing checkout at $SEALWING_DIR (set SEALWING_DIR)." >&2; exit 1; }
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
(cd "$SEALWING_DIR" && cargo build --quiet --bin sealwing) || { echo "Building Sealwing failed." >&2; exit 1; }
SW="$SEALWING_DIR/target/debug/sealwing"
export SEALWING_HOME="$WORK/home" SEALWING_PIN=test-pin-123 # a throwaway home; the PIN protects nothing kept

cleanup() {
    # Each line ends in "|| true": a watcher that already ended must not stop the rest of the cleanup.
    [ -n "${WATCHER:-}" ] && kill "$WATCHER" 2>/dev/null || true
    [ -n "${SERVER:-}" ] && kill "$SERVER" 2>/dev/null || true
    [ -n "${MODEL:-}" ] && kill "$MODEL" 2>/dev/null || true
    [ "$PLATFORM" = android ] && adb reverse --remove "tcp:$PORT" >/dev/null 2>&1 || true
    # The built apps are deleted: each would be one more "Purpie" in Spotlight (the next run links them again).
    [ "$PLATFORM" = android ] || rm -rf "$REPO/ios/build/dd/Build/Products"
    true
}
trap cleanup EXIT INT TERM

python3 "$REPO/shared/scripts/echo_model.py" "$MODEL_PORT" >"$WORK/model.log" 2>&1 &
MODEL=$!
"$SW" setup --yes --route forwarder --address "127.0.0.1:$PORT" --llm-url "http://127.0.0.1:$MODEL_PORT/v1" \
    --llm-model none --profile Home >"$WORK/setup.log" 2>&1 || { cat "$WORK/setup.log"; exit 1; }
"$SW" run >"$WORK/sealwing.log" 2>&1 &
SERVER=$!
for _ in $(seq 1 30); do
    curl -sk -o /dev/null -m 2 "https://127.0.0.1:$PORT/v1/health" && break
    kill -0 "$SERVER" 2>/dev/null || { cat "$WORK/sealwing.log"; echo "Sealwing did not start." >&2; exit 1; }
    sleep 1
done
"$SW" profile add Work >>"$WORK/setup.log" 2>&1
echo "Sealwing running on 127.0.0.1:$PORT with the profiles home and work."

# While the app is open: once a turn finished in the profile work (the test's second message), rotate home's key and
# add a profile. Not asked for by the test: the Mac's test runner can write nowhere this script can read.
(
    until "$SW" logs 2>/dev/null | grep -q '"code":"turn_finished".*"profile":"work"'; do sleep 1; done
    "$SW" rotate home >>"$WORK/changes.log" 2>&1
    "$SW" profile add Later >>"$WORK/changes.log" 2>&1
) &
WATCHER=$!

PAIRING="$("$SW" pair 2>&1 | grep -o 'ssmp1\.[A-Za-z0-9_-]*' | head -1)" # one use, 5 minutes
[ -n "$PAIRING" ] || { echo "Sealwing printed no pairing text." >&2; exit 1; }

status=0
if [ "$PLATFORM" = android ]; then
    ANDROID_SERIAL="${ANDROID_SERIAL:-$(adb devices | awk '$2 == "device" {print $1; exit}')}"
    [ -n "$ANDROID_SERIAL" ] || { echo "No running emulator or phone (adb devices)." >&2; exit 1; }
    export ANDROID_SERIAL
    adb reverse "tcp:$PORT" "tcp:$PORT" >/dev/null # the emulator's 127.0.0.1:PORT is this computer's
    (cd "$REPO/android" && ./gradlew connectedDebugAndroidTest \
        "-Pandroid.testInstrumentationRunnerArguments.class=app.purpie.SealwingFlowTest" \
        "-Pandroid.testInstrumentationRunnerArguments.sealwing=1" \
        "-Pandroid.testInstrumentationRunnerArguments.pairing=$PAIRING" \
        "-Pandroid.testInstrumentationRunnerArguments.host=127.0.0.1" \
        "-Pandroid.testInstrumentationRunnerArguments.port=$PORT" \
        "-Pandroid.testInstrumentationRunnerArguments.scale=${TIMEOUT_SCALE:-1}") >"$WORK/gradle.log" 2>&1 || status=$?
    [ "$status" -eq 0 ] || grep -E "FAILED|AssertionError|Exception|BUILD" "$WORK/gradle.log" | head -40
else
    cd "$REPO/ios"
    command -v xcodegen >/dev/null && xcodegen generate --quiet
    if [ "$PLATFORM" = mac ]; then
        DESTINATION="platform=macOS,variant=Mac Catalyst"
        EXTRA="-allowProvisioningUpdates"
    else
        DEVICE="${DEVICE:-iPad Air 11-inch (M4)}"
        xcrun simctl boot "$DEVICE" 2>/dev/null || true
        xcrun simctl uninstall "$DEVICE" app.purpie 2>/dev/null || true
        DESTINATION="platform=iOS Simulator,name=$DEVICE"
        EXTRA=""
    fi
    TEST_RUNNER_SEALWING=1 TEST_RUNNER_PAIRING="$PAIRING" TEST_RUNNER_HOST=127.0.0.1 TEST_RUNNER_PORT="$PORT" \
        TEST_RUNNER_SHOTS="${SHOTS:-}" TEST_RUNNER_TIMEOUT_SCALE="${TIMEOUT_SCALE:-1}" \
        xcodebuild -project Purpie.xcodeproj -scheme Purpie -destination "$DESTINATION" $EXTRA \
        -disableAutomaticPackageResolution -only-testing:"PurpieUITests/SealwingFlowTests" \
        -derivedDataPath build/dd -resultBundlePath "$WORK/result.xcresult" test 2>&1 | tee "$WORK/xcodebuild.log" \
        | grep -E "Test Case|error:|TEST (SUCCEEDED|FAILED)" || true
    grep -q "TEST SUCCEEDED" "$WORK/xcodebuild.log" || status=1
fi

# What Sealwing logged (ids and codes only): the pairing, and the key of each profile's messages.
"$SW" logs 2>/dev/null | grep -cE '"code":"device_paired"' | sed 's/^/Devices paired: /'
[ "$status" -eq 0 ] && echo "TESTS PASSED" || echo "TESTS FAILED (logs: $WORK)"
exit "$status"
