#!/bin/sh
# run-phone.sh — run one WebGPU/wasm harness page on an attached phone.
#
#     ./run-phone.sh chrome  sha256.html   "engine=webgpu"     # Chromium
#     ./run-phone.sh firefox sha256.html   "engine=wasm"       # Firefox for Android
#     ./run-phone.sh chrome  hashx.html    "engine=webgpu&quick=1"
#
# The page is served from this checkout (not copied to the phone), so the kernels
# under test are the committed ones. Two adb bridges make that possible without
# putting either end on a network:
#
#   adb reverse tcp:$PORT tcp:$PORT      phone's localhost:$PORT -> this machine
#   (Chrome only, optional) adb forward tcp:9222 localabstract:chrome_devtools_remote
#
# The result comes back as a POST to webgpu/phone-serve.py, so the same path
# works in browsers with and without a debugger socket: Firefox for Android has
# no CDP at all.
#
# Env: PORT (default 8093), WAIT seconds (default 900), ADB (device serial),
#      PAGE query may be empty. The report is printed as JSON and also appended
#      to $REPORT (default /tmp/phone-report.jsonl).
set -eu

cd "$(dirname "$0")/.."
BROWSER=${1:-}
PAGE=${2:-}
QUERY=${3:-}
PORT=${PORT:-8093}
WAIT=${WAIT:-900}
REPORT=${REPORT:-/tmp/phone-report.jsonl}

case "$BROWSER" in
    chrome)  PKG=com.android.chrome ;;
    firefox) PKG=org.mozilla.firefox ;;
    *) echo "usage: $0 <chrome|firefox> <page.html> [query]" >&2; exit 2 ;;
esac
[ -n "$PAGE" ] || { echo "usage: $0 <chrome|firefox> <page.html> [query]" >&2; exit 2; }

ADB=${ADB:-adb}
[ -n "$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1; exit}')" ] || {
    echo "run-phone.sh: no adb device (check USB debugging)" >&2; exit 1; }

# The screen must stay awake: a phone that sleeps stops painting and, on the
# Chrome path, may drop the page's GPU context.
"$ADB" shell svc power stayon usb >/dev/null 2>&1 || true

# The run stamp is load-bearing twice: both browsers reuse a tab when the URL is
# identical, so the page would never re-execute; and a tab left over from an
# earlier run can post its own report late, so the stamp is also how the reader
# below tells this run's report from one that arrived out of order.
STAMP=$(date +%s)
URL="http://localhost:$PORT/webgpu/$PAGE?report=1&run=$STAMP"
[ -n "$QUERY" ] && URL="$URL&$QUERY"

# A fresh report file per run keeps "is this the run that finished?" simple.
: > "$REPORT"
"$ADB" reverse "tcp:$PORT" "tcp:$PORT" >/dev/null
python3 webgpu/phone-serve.py --port "$PORT" --out "$REPORT" > /tmp/phone-serve.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null || true' EXIT INT TERM

# Wait for the server to accept a request rather than sleeping blind.
for _ in $(seq 1 50); do
    curl -sf -o /dev/null "http://127.0.0.1:$PORT/webgpu/$PAGE" && break
    sleep 0.1
done

# Opening the URL with the package named skips the "open with" chooser. The
# browser stays in the foreground; nothing here taps the screen. The URL must
# survive two shells - this one and `adb shell`'s - because "&quick=1" would
# otherwise background the am command on the device.
"$ADB" shell "am start -a android.intent.action.VIEW -d '$URL' -p $PKG" >/dev/null

# Wait for the page's own report. The beacon posts once, after the harness has
# finished every measurement it does.
i=0
while [ "$i" -lt "$WAIT" ]; do
    if [ -s "$REPORT" ]; then
        # An empty string means the only reports so far came from a leftover
        # tab; the script keeps waiting rather than printing another run's
        # numbers under this run's heading.
        RESULT=$(python3 - "$REPORT" "$STAMP" <<'PY'
import json, sys
wanted = "run=" + sys.argv[2]
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        report = json.loads(line)
    except ValueError:
        continue
    if wanted in report.get("url", ""):
        print(json.dumps(report["result"], indent=2, sort_keys=True))
        break
PY
)
        if [ -n "$RESULT" ]; then
            printf '%s\n' "$RESULT"
            exit 0
        fi
    fi
    i=$((i + 1))
    sleep 1
done
echo "run-phone.sh: no report after ${WAIT}s ($BROWSER $PAGE)" >&2
echo "  server log: /tmp/phone-serve.log" >&2
# Firefox's first launch can sit on its welcome screen; that is the common cause
# of an empty report on the first firefox run.
exit 1
