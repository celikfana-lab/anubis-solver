#!/usr/bin/env python3
"""Regenerate tests/data/crowdsec_module.js with the server's own obfuscator.

This is a maintainer tool, not part of the test run: it shells out to Node and
uses the vendored javascript-obfuscator from a CrowdSec checkout.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

KEY = "deadbeefcafebabe00112233445566778899aabbccddeeff0123456789abcdef"
EPOCH = 12345
NODE_SCRIPT = r"""
global.self = global;
const fs = require('fs');
const O = require(process.argv[1]);
const opts = Object.assign({}, O.getOptionsByPreset('high-obfuscation'), {
  reservedStrings: ['__CSEC_CHALLENGE_HOOK_v1__', '__CSEC_CUSTOM_DETECT_v1__'],
  disableConsoleOutput: false,
});
const src = `(function(){var hookName="__CSEC_CHALLENGE_HOOK_v1__";var key="${process.argv[2]}";var epoch=${process.argv[3]};function invoke(){var hook=globalThis[hookName];if(typeof hook==="function"){hook({key:key,epoch:epoch});return;}setTimeout(invoke,10);}invoke();})();`;
process.stdout.write(O.obfuscate(src, opts).getObfuscatedCode());
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--crowdsec", default="../crowdsec",
                    help="path to the CrowdSec checkout")
    ap.add_argument("--out", default="tests/data/crowdsec_module.js")
    args = ap.parse_args()

    node = shutil.which("node")
    if node is None:
        print("node not found", file=sys.stderr)
        return 1
    obf = Path(args.crowdsec) / "pkg/appsec/challenge/js/obfuscate/javascript-obfuscator.js"
    if not obf.exists():
        print(f"obfuscator not found: {obf}", file=sys.stderr)
        return 1
    proc = subprocess.run(
        [node, "-e", NODE_SCRIPT, "--", str(obf), KEY, str(EPOCH)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return proc.returncode
    Path(args.out).write_text(proc.stdout)
    print(f"wrote {args.out} ({len(proc.stdout)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
