#!/usr/bin/env bash
# Build and run a local go-away gate for the e2e test.
#
#   tests/run-goaway-gate.sh [difficulty]
#   GOAWAY_URL=http://127.0.0.1:8930 python3 tests/test_goaway.py
#
# Needs a go-away checkout (GOAWAY_SRC, default ../go-away) and Go.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${GOAWAY_SRC:-$ROOT/../go-away}
DIFF=${1:-12}
PORT=${GOAWAY_PORT:-8930}
BACKEND_PORT=$((PORT + 1))

if [[ ! -f "$SRC/cmd/go-away/main.go" ]]; then
    echo "no go-away checkout at $SRC (set GOAWAY_SRC)" >&2
    exit 1
fi
if ! command -v go >/dev/null; then
    echo "go is required to build the gate" >&2
    exit 1
fi

TMP=$(mktemp -d)
BIN=${GOAWAY_BIN:-$TMP/go-away}
SITE=$TMP/site
mkdir -p "$SITE"
printf 'hello from backend\n' > "$SITE/index.html"

cleanup() {
    kill "${GATE_PID:-}" "${BACKEND_PID:-}" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

if [[ -z "${GOAWAY_BIN:-}" ]]; then
    (cd "$SRC" && go build -o "$BIN" ./cmd/go-away)
fi

cat > "$TMP/policy.yml" <<POLICY
challenges:
  js-pow-sha256:
    runtime: js
    parameters:
      path: "js-pow-sha256"
      js-loader: load.mjs
      wasm-runtime: runtime.wasm
      wasm-runtime-settings:
        difficulty: $DIFF
      verify-probability: 1.0
rules:
  - name: challenge-all
    action: challenge
    settings:
      challenges: [ js-pow-sha256 ]
POLICY

python3 -m http.server "$BACKEND_PORT" --bind 127.0.0.1 --directory "$SITE" \
    >/dev/null 2>&1 &
BACKEND_PID=$!

"$BIN" --bind "127.0.0.1:$PORT" \
    --backend "127.0.0.1:$PORT=http://127.0.0.1:$BACKEND_PORT" \
    --policy "$TMP/policy.yml" --path /.goaway --slog-level WARN &
GATE_PID=$!

echo "go-away gate on http://127.0.0.1:$PORT (difficulty $DIFF, backend says hello from backend)" >&2
wait "$GATE_PID"
