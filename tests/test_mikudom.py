#!/usr/bin/env python3
"""MikuDOM tests: the fpscanner environment model.

The unit half needs no network. When a CrowdSec checkout and node are present,
the same document is fed to the real, unobfuscated fpscanner and its own
generateFingerprintScannerId()/runDetectionRules() must agree — that is the
check that the C port is the scan, not a lookalike.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anubis_solver import (
    AnubisSolver,
    CrowdSecChallenge,
    MIKUDOM_DEFAULT_PROFILE,
    MIKUDOM_PROFILES,
    mikudom_fingerprint,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FAILS = 0
KEY = "deadbeefcafebabe00112233445566778899aabbccddeeff0123456789abcdef"


def check(name: str, cond: bool, detail: str = "") -> None:
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name} {detail}")


def node_scan(fpscanner: Path, fp: dict) -> dict:
    script = r"""
const fs = require('fs');
(0, eval)(fs.readFileSync(process.argv[1], 'utf8'));
const fp = JSON.parse(fs.readFileSync(0, 'utf8'));
const S = globalThis.CrowdsecFingerprintScanner;
const s = new S();
s.fingerprint = fp;
process.stdout.write(JSON.stringify({
  fsid: s.generateFingerprintScannerId(),
  details: s.runDetectionRules(),
}));
"""
    proc = subprocess.run(
        [shutil.which("node") or "node", "-e", script, str(fpscanner)],
        input=json.dumps(fp), text=True, capture_output=True, timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "node failed")
    return json.loads(proc.stdout)


def main() -> int:
    solver = AnubisSolver()
    check("mikudom present", solver.mikudom)
    check("profile list", tuple(solver.mikudom_profiles()) == MIKUDOM_PROFILES,
          str(solver.mikudom_profiles()))

    expect = {
        "chrome-win": "Windows NT 10.0",
        "chrome-linux": "(X11; Linux x86_64)",
        "firefox-linux": "Firefox/133.0",
        "safari-mac": "Version/18.1",
    }
    docs: dict[str, dict] = {}
    for name in MIKUDOM_PROFILES:
        fp = json.loads(solver.mikudom_fingerprint(name, "https://h/protected",
                                                  "abcdefghijklm"))
        docs[name] = fp
        check(f"{name}: nonce echoed", fp["nonce"] == "abcdefghijklm")
        check(f"{name}: url echoed", fp["url"] == "https://h/protected")
        check(f"{name}: clean fastBotDetection", fp["fastBotDetection"] is False)
        details = fp["fastBotDetectionDetails"]
        check(f"{name}: 21 detection rules", len(details) == 21, str(len(details)))
        check(f"{name}: no detection fired",
              not any(d.get("detected") for d in details.values()))
        fsid = fp["fsid"]
        parts = fsid.split("_")
        check(f"{name}: fsid shape", fsid.startswith("FS1_") and
              len(parts) == 10, fsid)
        check(f"{name}: fsid flags", "".join(parts[1]) == "0" * 21)
        check(f"{name}: fsid locale", "tEurope-Amsterdam" in fsid)
        check(f"{name}: ua", expect[name] in fp["signals"]["browser"]["userAgent"])
        check(f"{name}: languages consistent",
              fp["signals"]["locale"]["languages"]["languages"][0] ==
              fp["signals"]["locale"]["languages"]["language"])
        check(f"{name}: contexts mirror",
              fp["signals"]["contexts"]["webWorker"]["userAgent"] ==
              fp["signals"]["browser"]["userAgent"])

    check("default profile", json.loads(mikudom_fingerprint())["signals"]
          ["browser"]["userAgent"] == docs[MIKUDOM_DEFAULT_PROFILE]["signals"]
          ["browser"]["userAgent"])

    # The real scanner, on the same document. This is the strong check: the
    # fsid and every detection rule come from the upstream source.
    crowdsec_src = Path(os.environ.get("CROWDSEC_SRC", ROOT.parent / "crowdsec"))
    fpscanner = (crowdsec_src / "pkg/appsec/challenge/js/fpscanner/"
                 "fpscanner.js")
    if shutil.which("node") and fpscanner.exists():
        print(f"  .. fpscanner: {fpscanner}")
        for name, fp in docs.items():
            try:
                got = node_scan(fpscanner, fp)
            except Exception as exc:  # noqa: BLE001 - report, do not abort
                check(f"{name}: node scan", False, str(exc))
                continue
            check(f"{name}: fsid matches fpscanner",
                  got["fsid"] == fp["fsid"], f'{got["fsid"]} != {fp["fsid"]}')
            check(f"{name}: detection details match",
                  got["details"] == fp["fastBotDetectionDetails"])
            check(f"{name}: fpscanner is clean",
                  not any(d.get("detected") for d in got["details"].values()))
    else:
        print("  skip node/fpscanner cross-check "
              "(set CROWDSEC_SRC or install node)")

    # End to end through the existing CrowdSec path, using the committed
    # obfuscated module as the K_epoch carrier.
    module = (HERE / "data" / "crowdsec_module.js").read_text()
    if solver.crowdsec_js:
        challenge = CrowdSecChallenge(
            difficulty=4,
            salt="00112233445566778899aabbccddeeff",
            salt_mac="00" * 32,
            timestamp=str(int(time.time() * 1_000_000_000)),
            seed="ab" * 16,
            module_js=module,
        )
        sol = challenge.solve(solver, profile="chrome-linux",
                              url="https://h/protected")
        fp = json.loads(sol.fingerprint)
        check("solve uses MikuDOM", fp["fsid"].startswith("FS1_"))
        check("solve reports the page path", sol.payload["u"] == "/protected")
        check("solve signs the document",
              len(sol.payload["f"]) > 32 and len(sol.payload["sig"]) == 64)
        check("solve recovers the key", sol.key_hex == KEY)
    else:
        print("  skip solve integration (QUICKJS=0 build)")

    if FAILS:
        print(f"\n{FAILS} failure(s)")
        return 1
    print("\nall mikudom checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
