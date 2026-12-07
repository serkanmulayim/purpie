#!/usr/bin/env bash
# Runs Purpie iOS's UI tests against a real Sealish: the echo gateway (sealish/tools/echo_gateway.py) answers instead of a
# model. Finds or downloads Sealish and hermes-agent (at Sealish's pinned commit), prepares Hermes's test environment,
# starts the gateway, makes one pairing code per test, runs the tests and stops everything again.
#
#   ios/scripts/e2e.sh                                   # iPad simulator
#   DEVICE="iPhone 17" ios/scripts/e2e.sh                # another simulator
#   SEALISH_DIR=… HERMES_AGENT_DIR=… ios/scripts/e2e.sh    # existing checkouts
#   SHOTS=/tmp/shots ios/scripts/e2e.sh                  # also save screenshots there
#   ONLY=testApprovalCard ios/scripts/e2e.sh             # one test
#   MAC=1 ios/scripts/e2e.sh                             # the Mac app's tests (MacFlowTests) on this Mac
#   TIMEOUT_SCALE=3 RETRIES=1 ios/scripts/e2e.sh         # slow machines (CI): longer waits, one retry per failed test
set -euo pipefail

IOS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK:-$IOS/build/e2e}" # downloads, the gateway's home and logs
DEVICE="${DEVICE:-iPad Air 11-inch (M4)}" # the default, or any available iPad when this one is missing
PORT="${PORT:-8790}"
CODES="${CODES:-30}" # pairing codes made for the tests (one per test, plus spares)
mkdir -p "$WORK"
touch "$IOS/build/.metadata_never_index" # Spotlight skips the built copies of the app

# Find a checkout, or download it (git URL, ref) into the work folder.
checkout() {
    local dir="$1" url="$2" ref="$3"
    if [ ! -d "$dir/.git" ] && [ ! -f "$dir/.git" ]; then
        echo "Downloading $url at ${ref:0:12} into $dir ..."
        git init -q "$dir"
        git -C "$dir" fetch -q --depth 1 "$url" "$ref"
        git -C "$dir" checkout -q FETCH_HEAD
    fi
}

# Sealish: an explicit checkout, the sibling of this repo, or a download of main.
SEALISH="${SEALISH_DIR:-}"
[ -z "$SEALISH" ] && [ -d "$IOS/../../sealish/tools" ] && SEALISH="$(cd "$IOS/../../sealish" && pwd)"
if [ -z "$SEALISH" ]; then
    SEALISH="$WORK/sealish"
    checkout "$SEALISH" https://github.com/serkanmulayim/sealish.git main
fi

# hermes-agent: an explicit checkout, the sibling one, or a download at Sealish's pin.
AGENT="${HERMES_AGENT_DIR:-}"
[ -z "$AGENT" ] && [ -d "$SEALISH/../hermes-agent/hermes_cli" ] && AGENT="$(cd "$SEALISH/../hermes-agent" && pwd)"
if [ -z "$AGENT" ]; then
    AGENT="$WORK/hermes-agent"
    checkout "$AGENT" https://github.com/NousResearch/hermes-agent.git "$(tr -d '[:space:]' < "$SEALISH/tests/hermes-agent.pin")"
fi

# Hermes's isolated test environment (quick when it is already current), and its Python.
(cd "$AGENT" && ./setup-hermes.sh --runtime-only --test-environment >"$WORK/setup.log" 2>&1) || {
    tail -30 "$WORK/setup.log"; echo "Preparing Hermes's test environment failed." >&2; exit 1; }
PY="$(ls -td "$HOME"/.hermes/installs/*/test-environment/gen-*/venv/bin/python 2>/dev/null | head -1)"
[ -x "$PY" ] || { echo "No Hermes test environment Python found." >&2; exit 1; }

# The echo gateway in a fresh home; stopped on exit, also after a failure or Ctrl-C.
HOME_DIR="$WORK/echo-home"
CONTROL="$WORK/control" # a test writes "restart" here; the gateway is then restarted (same home and keys)
rm -rf "$HOME_DIR" "$CONTROL"
mkdir -p "$CONTROL"
cleanup() {
    [ -n "${WATCHER:-}" ] && kill "$WATCHER" 2>/dev/null
    [ -n "${HEALTH:-}" ] && kill "$HEALTH" 2>/dev/null
    [ -f "$WORK/gateway.pid" ] && kill "$(cat "$WORK/gateway.pid")" 2>/dev/null
    # The built apps are deleted: each would be one more "Purpie" in Spotlight (the next run links them again).
    rm -rf "$IOS/build/dd/Build/Products"
    true
}
trap cleanup EXIT INT TERM

# Start the gateway and wait for its pairing text (it prints one at every start). The tests pair more often
# than Sealish allows per minute (10), so the gateway gets a higher limit. Each start has its own log
# (gateway-1.log, gateway-2.log, …); gateway.log points to the current one.
rm -f "$WORK"/gateway*.log
NTFY_APP_URL=https://purpie-e2e.example.ts.net:8443 # what the gateway tells phones; no server is there
start_gateway() {
    local n=1
    while [ -e "$WORK/gateway-$n.log" ]; do n=$((n + 1)); done
    local log="$WORK/gateway-$n.log"
    ln -sf "gateway-$n.log" "$WORK/gateway.log"
    # The ntfy notifications are on for the Settings test, with no ntfy program: phones get their topic, the test
    # notification answers "not sent", and nothing is posted anywhere.
    (cd "$AGENT" && OPENROUTER_API_KEY="" OPENAI_API_KEY="" ANTHROPIC_API_KEY="" PYTHONPATH="$AGENT" \
        exec "$PY" -u "$SEALISH/tools/echo_gateway.py" --port "$PORT" --home "$HOME_DIR" --delay 0.5 --pair-limit 1000 \
        --ecc-only-phones \
        --notifications "$NTFY_APP_URL") >"$log" 2>&1 &
    echo $! >"$WORK/gateway.pid"
    for _ in $(seq 1 60); do
        grep -q "ssmp1\." "$log" 2>/dev/null && return 0
        kill -0 "$(cat "$WORK/gateway.pid")" 2>/dev/null || break
        sleep 1
    done
    cat "$WORK/gateway.log"
    echo "The echo gateway did not start." >&2
    return 1
}
start_gateway
echo "Echo gateway running on 127.0.0.1:$PORT."

# Health log: every 5 s, the time, Sealish's HTTP status (000 = no answer) and its answer time (shows when and how
# long it stalls).
(
    while true; do
        printf '%s %s\n' "$(date -u +%H:%M:%S)" \
            "$(curl -sk -o /dev/null -m 10 -w '%{http_code} %{time_total}s' "https://127.0.0.1:$PORT/v1/health" || true)"
        sleep 5
    done
) >"$WORK/health.log" 2>&1 &
HEALTH=$!

# Restart the gateway when a test asks (a restart of Hermes, as the app sees it).
(
    while true; do
        if [ -f "$CONTROL/restart" ]; then
            rm -f "$CONTROL/restart" "$CONTROL/restarted"
            kill "$(cat "$WORK/gateway.pid")" 2>/dev/null
            sleep "$(cat "$CONTROL/down-seconds" 2>/dev/null || echo 3)"
            start_gateway >/dev/null && touch "$CONTROL/restarted"
        fi
        sleep 0.5
    done
) &
WATCHER=$!

# One pairing code per test (they last 5 minutes after the gateway's clock, so make them now).
PAIRING=$(cd "$AGENT" && HERMES_HOME="$HOME_DIR" PYTHONPATH="$AGENT" "$PY" "$IOS/scripts/pair_codes.py" "$CODES" --address "127.0.0.1:$PORT" | paste -sd, -)

# Build and run the UI tests on a fresh simulator install. Simulator builds are signed to run locally (no Apple
# account needed); unsigned ones would get no Keychain, which holds the device keys.
cd "$IOS"
command -v xcodegen >/dev/null && xcodegen generate --quiet
if [ "${MAC:-}" = 1 ]; then
    # The Mac app (Mac Catalyst), no simulator: the tests use this Mac's keyboard and pointer while they run. The
    # tested build has the id app.purpie.test, so an installed Purpie keeps its pairing and chats.
    DESTINATION="platform=macOS,variant=Mac Catalyst"
    SUITE="${SUITE:-MacFlowTests}"
    EXTRA="-allowProvisioningUpdates"
else
    if ! xcrun simctl list devices available | grep -qF "    $DEVICE ("; then
        DEVICE="$(xcrun simctl list devices available | grep -E "^ +iPad" | head -1 | sed -E 's/^ +(.*) \([0-9A-F-]+\).*/\1/')"
        echo "Using the simulator $DEVICE."
    fi
    xcrun simctl boot "$DEVICE" 2>/dev/null || true
    xcrun simctl uninstall "$DEVICE" app.purpie 2>/dev/null || true
    DESTINATION="platform=iOS Simulator,name=$DEVICE"
    SUITE="${SUITE:-EchoFlowTests}"
    EXTRA=""
fi
TEST_RUNNER_PAIRING="$PAIRING" TEST_RUNNER_HOST=127.0.0.1 TEST_RUNNER_PORT="$PORT" TEST_RUNNER_SHOTS="${SHOTS:-}" \
    TEST_RUNNER_CONTROL="$CONTROL" TEST_RUNNER_TIMEOUT_SCALE="${TIMEOUT_SCALE:-1}" \
    xcodebuild -project Purpie.xcodeproj -scheme Purpie -destination "$DESTINATION" $EXTRA \
    -disableAutomaticPackageResolution \
    -only-testing:"PurpieUITests/$SUITE${ONLY:+/$ONLY}" \
    ${RETRIES:+-retry-tests-on-failure -test-iterations $((RETRIES + 1))} -derivedDataPath build/dd -resultBundlePath "$WORK/result-$(date +%s).xcresult" test 2>&1 | tee "$WORK/xcodebuild.log" | grep -E "Test Case|error:|TEST (SUCCEEDED|FAILED)"
exit "${PIPESTATUS[0]}"
