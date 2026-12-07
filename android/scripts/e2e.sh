#!/usr/bin/env bash
# Runs Purpie Android's UI tests against a real Sealish: the echo gateway (sealish/tools/echo_gateway.py) answers
# instead of a model. Finds or downloads Sealish and hermes-agent (at Sealish's pinned commit), prepares Hermes's test
# environment, starts the gateway, makes the pairing codes, runs the tests on a running emulator and stops
# everything again. The build removes Purpie (debug) from that emulator when the tests end.
#
#   android/scripts/e2e.sh                                   # the running emulator
#   ANDROID_SERIAL=emulator-5556 android/scripts/e2e.sh      # one of several
#   SEALISH_DIR=… HERMES_AGENT_DIR=… android/scripts/e2e.sh    # existing checkouts
#   ONLY=approvalCard android/scripts/e2e.sh                 # one test
#   TIMEOUT_SCALE=3 RETRIES=1 android/scripts/e2e.sh         # slow machines (CI): longer waits, failed tests run once more
set -euo pipefail

ANDROID="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ANDROID/.." && pwd)"
WORK="${WORK:-$ANDROID/build/e2e}" # downloads, the gateway's home and logs
PORT="${PORT:-8797}" # not Sealish's default 8790: the iOS tests use that one
TESTS=app.purpie.EchoFlowTest
CODES_PER_TEST=3 # as EchoTestCase.CODES_PER_TEST
mkdir -p "$WORK"

# The emulator to use: ANDROID_SERIAL, or the first running one (never a phone that is connected too).
export ANDROID_SERIAL="${ANDROID_SERIAL:-$(adb devices | awk '/^emulator-[0-9]+\tdevice/ {print $1; exit}')}"
[ -n "$ANDROID_SERIAL" ] || { echo "No running emulator. Start one first." >&2; exit 1; }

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
[ -z "$SEALISH" ] && [ -d "$REPO/../sealish/tools" ] && SEALISH="$(cd "$REPO/../sealish" && pwd)"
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
rm -rf "$HOME_DIR"
cleanup() {
    [ -n "${WATCHER:-}" ] && pkill -P "$WATCHER" 2>/dev/null
    [ -n "${WATCHER:-}" ] && kill "$WATCHER" 2>/dev/null
    [ -f "$WORK/gateway.pid" ] && kill "$(cat "$WORK/gateway.pid")" 2>/dev/null
    adb reverse --remove "tcp:$PORT" >/dev/null 2>&1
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
lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 && { echo "Port $PORT is in use (set PORT)." >&2; exit 1; }
start_gateway
echo "Echo gateway running on 127.0.0.1:$PORT; tests run on $ANDROID_SERIAL."
adb reverse "tcp:$PORT" "tcp:$PORT" >/dev/null # the emulator's 127.0.0.1:PORT is this computer's

# Restart the gateway when a test asks: it writes "restart <seconds down>" to the device log (a restart of Hermes,
# as the app sees it).
adb logcat -c
(
    adb logcat -v raw -s PurpieE2E:I | while read -r word seconds; do
        [ "$word" = restart ] || continue
        kill "$(cat "$WORK/gateway.pid")" 2>/dev/null
        sleep "${seconds:-3}"
        start_gateway >/dev/null || true
    done
) &
WATCHER=$!

# New pairing codes (each works once): CODES_PER_TEST for every test, in the order the tests find them.
pairing_codes() {
    local tests
    tests=$(grep -c "@Test" "$ANDROID/app/src/androidTest/java/app/purpie/EchoFlowTest.kt")
    (cd "$AGENT" && HERMES_HOME="$HOME_DIR" PYTHONPATH="$AGENT" "$PY" "$REPO/ios/scripts/pair_codes.py" \
        $((tests * CODES_PER_TEST)) --address "127.0.0.1:$PORT") | paste -sd, -
}

# Run the tests named in $1 (a class, or class#method list), with fresh pairing codes.
RESULTS="$ANDROID/app/build/outputs/androidTest-results/connected/debug"
run_tests() {
    (cd "$ANDROID" && ./gradlew connectedDebugAndroidTest \
        "-Pandroid.testInstrumentationRunnerArguments.class=$1" \
        "-Pandroid.testInstrumentationRunnerArguments.pairing=$(pairing_codes)" \
        "-Pandroid.testInstrumentationRunnerArguments.host=127.0.0.1" \
        "-Pandroid.testInstrumentationRunnerArguments.port=$PORT" \
        "-Pandroid.testInstrumentationRunnerArguments.scale=${TIMEOUT_SCALE:-1}") >"$WORK/gradle.log" 2>&1
}

# One line per test from the result files: "passed|failed|skipped <name>".
report() {
    python3 - "$RESULTS" <<'PY'
import glob, sys, xml.etree.ElementTree as ET
for path in glob.glob(sys.argv[1] + "/TEST-*.xml"):
    for case in ET.parse(path).getroot().iter("testcase"):
        state = "failed" if case.find("failure") is not None or case.find("error") is not None else \
            "skipped" if case.find("skipped") is not None else "passed"
        print(state, case.get("name"))
PY
}

status=0
run_tests "$TESTS${ONLY:+#$ONLY}" || status=$?
report | tee "$WORK/report.txt"
for ((try = 0; try < ${RETRIES:-0}; try++)); do
    failed=$(awk '$1 == "failed" {print $2}' "$WORK/report.txt")
    [ -n "$failed" ] || break
    echo "Running the failed tests once more: $(echo $failed)"
    cp "$WORK/gradle.log" "$WORK/gradle-first.log"
    status=0
    run_tests "$(for name in $failed; do printf '%s#%s,' "$TESTS" "$name"; done | sed 's/,$//')" || status=$?
    report | tee "$WORK/report.txt"
done
if [ "$status" -ne 0 ]; then
    grep -E "FAILED|AssertionError|Exception|BUILD" "$WORK/gradle.log" | head -40
    echo "TESTS FAILED (log: $WORK/gradle.log, screenshots: $ANDROID/app/build/outputs/connected_android_test_additional_output)"
else
    echo "TESTS PASSED"
fi
exit "$status"
