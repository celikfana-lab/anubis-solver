#!/usr/bin/env python3
"""CrowdSec AppSec challenge tests: PoW, K_epoch, submit body, E2E.

The unit half needs no network. The E2E half runs only when CROWDSEC_URL points
at a live challenge (tests/run-crowdsec-gate.sh starts one from the CrowdSec
checkout and sets it).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anubis_solver import (
    AnubisSolver,
    CrowdSecClient,
    SolverError,
    crowdsec_fingerprint,
    parse_crowdsec_challenge,
)

HERE = Path(__file__).resolve().parent
KEY = "deadbeefcafebabe00112233445566778899aabbccddeeff0123456789abcdef"
EPOCH = 12345
FAILS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name} {detail}")


def ref_bits_ok(digest: bytes, difficulty: int) -> bool:
    full, rem = divmod(difficulty, 8)
    if any(b != 0 for b in digest[:full]):
        return False
    return not (rem and digest[full] & (0xFF << (8 - rem)))


def ref_pow(salt: str, difficulty: int, limit: int = 5_000_000) -> str:
    for nonce in range(limit):
        n = ""
        v = nonce
        if v == 0:
            n = "0"
        else:
            digits = "0123456789abcdefghijklmnopqrstuvwxyz"
            while v:
                v, r = divmod(v, 36)
                n = digits[r] + n
        digest = hashlib.sha256((salt + n).encode()).digest()
        if ref_bits_ok(digest, difficulty):
            return n
    raise AssertionError("reference PoW did not find a nonce")


def ref_submit(key_hex: str, r: str, ts: str, nonce: str, fp: str) -> tuple[str, str]:
    key = bytes.fromhex(key_hex)
    s = hmac.new(key, r.encode(), hashlib.sha256).hexdigest()
    enc = hmac.new(s.encode(), ("fpenc" + r).encode(), hashlib.sha256).hexdigest()
    xored = bytes(b ^ ord(enc[i % 64]) for i, b in enumerate(fp.encode()))
    f = base64.b64encode(xored).decode()
    sig = hmac.new(s.encode(), (r + ts + nonce + f).encode(), hashlib.sha256).hexdigest()
    return f, sig


def main() -> int:
    solver = AnubisSolver()
    print(f"native solver {solver.version}, threads={solver.threads}")
    check("crowdsec symbols present", hasattr(solver._native, "_has_crowdsec"))
    check("quickjs available", solver.crowdsec_js)

    print("pow")
    salt = "70d2c7ffa8762f72711a05448492dfe4"
    nonce, digest, ms = solver.crowdsec_pow(salt, 10)
    check("nonce found", bool(nonce), nonce)
    check("verify accepts it", solver.crowdsec_verify(salt, nonce, 10))
    check("hash matches", hashlib.sha256((salt + nonce).encode()).hexdigest() == digest)
    check("leading bits", ref_bits_ok(bytes.fromhex(digest), 10))
    check("wrong nonce rejected",
          solver.crowdsec_pow(salt, 4) and not solver.crowdsec_verify(salt, "0", 32))
    zero_nonce, zero_digest, _ = solver.crowdsec_pow(salt, 0)
    check("difficulty 0 is '0'", zero_nonce == "0")
    check("difficulty 0 digest", zero_digest == hashlib.sha256((salt + "0").encode()).hexdigest())
    check("reference agrees", solver.crowdsec_verify(salt, ref_pow(salt, 8), 8))

    print("key extraction")
    module = (HERE / "data" / "crowdsec_module.js").read_text()
    check("fixture hides the key", KEY not in module)
    started = time.perf_counter()
    key, epoch = solver.crowdsec_key(module)
    took = time.perf_counter() - started
    check("key recovered", key == KEY, key)
    check("epoch recovered", epoch == EPOCH, str(epoch))
    print(f"       ({took * 1000:.0f} ms for {len(module)} bytes)")
    try:
        solver.crowdsec_key("this is not javascript")
        check("garbage rejected", False)
    except SolverError:
        check("garbage rejected", True)
    try:
        started = time.perf_counter()
        solver.crowdsec_key("while (true) {}", timeout_ms=200)
        check("timeout enforced", False)
    except SolverError as exc:
        check("timeout enforced", "timed out" in str(exc), str(exc))
        check("timeout is prompt", time.perf_counter() - started < 2.0)

    print("submit body")
    r = "a975116e869c9bd2a596bacd1279f68c"
    ts = "1795890872118397037"
    nonce = ref_pow(salt, 8)
    fp = crowdsec_fingerprint()
    f, sig = solver.crowdsec_submit(KEY, r, ts, nonce, fp)
    want_f, want_sig = ref_submit(KEY, r, ts, nonce, fp)
    check("f matches reference", f == want_f)
    check("sig matches reference", sig == want_sig)

    print("page parsing")
    html = (
        '<html><body>'
        f'<script>var _powD=20,_powP="{salt}",_powM="abc",_ts="123",_r="{r}",'
        '_cjsT=500</script>'
        f'<script type="module">{module}</script>'
        '</body></html>'
    )
    challenge = parse_crowdsec_challenge(html)
    check("challenge parsed", challenge is not None)
    assert challenge is not None
    check("difficulty", challenge.difficulty == 20)
    check("salt", challenge.salt == salt)
    check("seed", challenge.seed == r)
    check("module captured", "CSEC_CHALLENGE_HOOK" in challenge.module_js)
    check("ordinary page is not a challenge", parse_crowdsec_challenge("<h1>hi</h1>") is None)

    print("provider detection")
    anubis_html = (
        '<script id="anubis_challenge" type="application/json">'
        '{"challenge": {"id": "x", "randomData": "00"}, "rules": {}}</script>'
    )
    check("detect anubis", solver.detect_provider(anubis_html) == "anubis")
    check("detect crowdsec", solver.detect_provider(html) == "crowdsec")
    check("detect neither", solver.detect_provider("<h1>hello</h1>") == "unknown")
    check("detect both", solver.detect_provider(anubis_html + html) == "anubis+crowdsec")
    check("mask anubis", solver.detect_provider_mask(anubis_html) == 0x01)
    check("mask crowdsec", solver.detect_provider_mask(html) == 0x02)

    url = os.environ.get("CROWDSEC_URL")
    if not url:
        print("e2e: skipped (set CROWDSEC_URL to run it)")
    else:
        print(f"e2e against {url}")
        with CrowdSecClient(url, solver=solver) as client:
            probe = client.session.get(url.rstrip("/") + "/", timeout=10)
            check("e2e detects crowdsec", solver.detect_provider(probe.text) == "crowdsec")
            page = client.get("/")
            check("challenge solved", page.status_code == 200 and "_powD=" not in page.text,
                  page.text[:80])
            protected = client.get("/protected")
            check("cookie accepted", protected.status_code == 200, protected.text[:80])
            check("solutions recorded", len(client.solutions) >= 1)

    if FAILS:
        print(f"\n{FAILS} failure(s)")
        return 1
    print("\nall crowdsec checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
