#!/usr/bin/env bash
# Build and run the local CrowdSec challenge gate used by the e2e test.
#
#   tests/run-crowdsec-gate.sh [difficulty]
#   CROWDSEC_URL=http://127.0.0.1:8925 python3 tests/test_crowdsec.py
#
# Needs a CrowdSec checkout (CROWDSEC_SRC, default ../crowdsec) and Go.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${CROWDSEC_SRC:-$ROOT/../crowdsec}
DIFF=${1:-12}

if [[ ! -f "$SRC/pkg/appsec/challenge/challenge.go" ]]; then
    echo "no CrowdSec checkout at $SRC (set CROWDSEC_SRC)" >&2
    exit 1
fi
if ! command -v go >/dev/null; then
    echo "go is required to build the harness" >&2
    exit 1
fi

GOVER=$(awk '$1=="go"{print $2; exit}' "$SRC/go.mod")
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cp "$ROOT/tests/crowdsec-gate/main.go" "$TMP/main.go"
cp "$SRC/go.sum" "$TMP/go.sum"
cat > "$TMP/go.mod" <<GOMOD
module crowdsec-gate

go $GOVER

require github.com/crowdsecurity/crowdsec v0.0.0

replace github.com/crowdsecurity/crowdsec => $SRC
GOMOD
(cd "$TMP" && go mod tidy >/dev/null && go build -o gate .)
"$TMP/gate" "$DIFF"
