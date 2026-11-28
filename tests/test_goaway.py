#!/usr/bin/env python3
"""go-away js-pow-sha256 tests: PoW vector, parser, detection, E2E.

The unit half needs no network. The E2E half runs only when GOAWAY_URL points at
a live gate (tests/run-goaway-gate.sh starts one from the go-away checkout).
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anubis_solver import (
    ANUBIS_PROVIDER_GOAWAY,
    AnubisSolver,
    GoAwayClient,
    SolverError,
)

FAILS = 0

# From go-away's embed/challenge/js-pow-sha256/test/.
CHALLENGE = "37964cdb86c8b4fe24ae9654cd40b0d6d68296ce846f4575ba414e41b07f2893"
TOKEN = CHALLENGE + "68cd110000000000"


def check(name: str, cond: bool, detail: str = "") -> None:
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name} {detail}")


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
        else:
            n += 8 - byte.bit_length()
            break
    return n


class _Resp:
    def __init__(self, text: str, url: str) -> None:
        self.text = text
        self.url = url


class _Session:
    headers: dict[str, str] = {}

    def __init__(self, script: str) -> None:
        self.script = script

    def get(self, url: str, **kwargs: object) -> _Resp:
        return _Resp(self.script, url)


def main() -> int:
    solver = AnubisSolver()
    print(f"native solver {solver.version}, threads={solver.threads}")
    check("go-away symbols present", hasattr(solver._native, "_has_goaway"))

    print("pow vector")
    check("test vector verifies", solver.goaway_verify(CHALLENGE, TOKEN, 20))
    check("difficulty is checked", not solver.goaway_verify(CHALLENGE, TOKEN, 22))
    check("wrong challenge rejected",
          not solver.goaway_verify("00" * 32, TOKEN, 20))
    check("short token rejected", not solver.goaway_verify(CHALLENGE, "00", 8))
    check("vector digest", leading_zero_bits(
        hashlib.sha256(bytes.fromhex(TOKEN)).digest()) >= 20)

    started = time.perf_counter()
    token, ms = solver.goaway_pow(CHALLENGE, 20)
    took = time.perf_counter() - started
    check("pow token prefix", token.startswith(CHALLENGE), token)
    check("pow token length", len(token) == len(CHALLENGE) + 16)
    check("pow verifies", solver.goaway_verify(CHALLENGE, token, 20))
    check("pow digest", leading_zero_bits(
        hashlib.sha256(bytes.fromhex(token)).digest()) >= 20)
    check("reference agrees", token == TOKEN, token)
    print(f"       ({took * 1000:.1f} ms, reported {ms:.1f} ms)")
    try:
        solver.goaway_pow("xyz", 8)
        check("bad hex rejected", False)
    except SolverError:
        check("bad hex rejected", True)

    print("page / loader parsing")
    page = (
        '<footer>Protected by <a href="https://git.gammaspectra.live/git/go-away">'
        'go-away</a></footer>'
        '<script async type="module" '
        'src="/.goaway/challenge/js-pow-sha256/script.mjs?cacheBust=abc"></script>'
    )
    check("detect goaway", solver.detect_provider(page) == "goaway")
    check("mask goaway",
          solver.detect_provider_mask(page) == ANUBIS_PROVIDER_GOAWAY)
    anubis_page = '<script id="anubis_challenge">{"randomData": "00", "rules": {}}</script>'
    crowdsec_page = (
        '<script>var _powD=20,_powP="00",_powM="00"</script>'
        '<script type="module">__CSEC_CHALLENGE_HOOK_v1__</script>'
    )
    check("detect anubis+goaway",
          solver.detect_provider(anubis_page + page) == "anubis+goaway")
    check("detect all three",
          solver.detect_provider(anubis_page + crowdsec_page + page)
          == "anubis+crowdsec+goaway")

    script = (
        'const info = await setup({ Path: "/.goaway/challenge/js-pow-sha256", '
        'Parameters: "" });\n'
        '__goaway_id: "9b2c542ec04c8f73aabb9c2df9ea9dfc",\n'
        '__goaway_challenge: "js-pow-sha256",\n'
    )
    client = GoAwayClient("http://127.0.0.1:8930", solver=solver,
                          session=_Session(script))
    challenge = client._parse_challenge(_Resp(page, "http://127.0.0.1:8930/"))
    check("path parsed", challenge.path == "/.goaway/challenge/js-pow-sha256")
    check("name parsed", challenge.name == "js-pow-sha256")
    check("id parsed", challenge.request_id == "9b2c542ec04c8f73aabb9c2df9ea9dfc")
    check("script url", challenge.script_url.startswith("http://127.0.0.1:8930/"))

    url = os.environ.get("GOAWAY_URL")
    if not url:
        print("e2e: skipped (set GOAWAY_URL to run it)")
    else:
        print(f"e2e against {url}")
        with GoAwayClient(url, solver=solver) as live:
            probe = live.session.get(live._abs("/"), timeout=10)
            check("e2e detects goaway", live.is_challenge(probe))
            solution = live.pass_challenge("/")
            check("e2e challenge name", solution.challenge.name == "js-pow-sha256")
            page_resp = live.get("/")
            check("e2e backend reached", page_resp.status_code == 200
                  and "hello from backend" in page_resp.text,
                  page_resp.text[:80])
            check("e2e solutions recorded", len(live.solutions) >= 1)

    if FAILS:
        print(f"\n{FAILS} failure(s)")
        return 1
    print("\nall go-away checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
