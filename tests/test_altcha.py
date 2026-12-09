#!/usr/bin/env python3
"""Altcha tests: the C PoW against hashlib, the challenge/solution pair, CLI.

Altcha's KDF is ``key = SHA256^cost(salt || nonce || counter)``, truncated to
``keyLength`` bytes, and a proof is valid when the key starts with
``keyPrefix``. The golden vectors below are the ones altcha 3.8.0 ships in
``tests/algorithms/sha.test.ts`` (itself cross-checked against
``altcha-lib-cpp``), re-derived here with hashlib so the C code is checked
against two independent implementations.

One caveat about that upstream file: its two "string counter" fixtures pass
``password.buffer`` to ``deriveKey`` instead of the value ``setCounter``
returns, so they actually hash ``nonce || 00000000``. ``solveChallenge`` uses
the return value, and so does this port; the string-mode vectors here are
therefore generated from the real equation (and checked with hashlib), not
copied from those two fixtures.

No network is needed. Set ALTCHA_URL to also fetch a live challenge from a
site that serves /api/challenge (the challenge is public; no cookies).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anubis_solver import (
    ALTCHA_CHALLENGE_PATH,
    ALTCHA_MAX_KEY,
    AltchaChallenge,
    AltchaSolution,
    AnubisSolver,
    SolverError,
    UnsupportedAlgorithm,
    _main,
)

FAILS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global FAILS
    if cond:
        print(f"  ok   {name}")
    else:
        FAILS += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def kdf(nonce_hex: str, salt_hex: str, cost: int, counter: int, mode: str,
        key_length: int = 32) -> str:
    """The Altcha equation, independently of the C library."""
    data = bytes.fromhex(salt_hex) + bytes.fromhex(nonce_hex)
    data += counter.to_bytes(4, "big") if mode == "uint32" else str(counter).encode()
    digest = hashlib.sha256(data).digest()
    for _ in range(max(1, cost) - 1):
        digest = hashlib.sha256(digest).digest()
    return digest[: min(key_length, ALTCHA_MAX_KEY)].hex()


NONCE = "39baf91a19d671f8231217f9e28342a6"
SALT = "5e00d5d152e1a5db7d44fb6404a40a5e"

# nonce, salt, cost, keyLength, counter mode, counter, expected key hex
VECTORS = [
    (NONCE, SALT, 1, 32, "uint32", 123,
     "6deccc5eecdb14c99d57129ef8f2f7d3e71812d8bd022c1caaf9e56512ec186c"),
    (NONCE, SALT, 2, 32, "uint32", 123,
     "54129dc0097cb40d1c75bd8dc1e5f713839b285d72f9685a3d91ab76ca2746ad"),
    # keyLength shorter than the digest truncates the reported key.
    ("c774801f8b77dcd6b4ac5af3ddef4bf7", "ec872e86862dfbfba12711690a373e1d",
     10, 16, "uint32", 555, "0024229df5acd9a8f2cd4dfe0b074369"),
    # keyLength longer than the digest clamps to 32 bytes (64 hex characters).
    ("ac5fa4c58c5be6dd7fbbcdb01faf140f", "b377aecf2fde853036e46a3a68cfb71a",
     10, 64, "uint32", 791,
     "0095329f2cd9eb0d8dce7c2a2f91a626275529c3bcbe56e0a6dafe8c83abf941"),
    # Decimal-text counters (the v1 wire format).
    (NONCE, SALT, 1, 32, "string", 123,
     "6947dbbf026e754df0ecc62952487a2eaa8e1cabfb3993ba23f370cee5d9b691"),
    (NONCE, SALT, 2, 32, "string", 123,
     "a69394e7a035f9edffeed339c55719b209666ef82b44e35c89654c798e92b4cc"),
]


def test_kdf(solver: AnubisSolver) -> None:
    print("derived keys (altcha 3.8.0 vectors + hashlib)")
    for nonce, salt, cost, key_len, mode, counter, expected in VECTORS:
        got = solver.altcha_derive(
            nonce, salt, cost, key_len, counter, mode == "string"
        )
        check(
            f"derive cost={cost} keyLength={key_len} {mode} counter={counter}",
            got == expected == kdf(nonce, salt, cost, counter, mode, key_len),
            f"{got} != {expected}",
        )


def test_solve(solver: AnubisSolver) -> None:
    print("solve and verify")
    params = {
        "algorithm": "SHA-256",
        "nonce": NONCE,
        "salt": SALT,
        "cost": 2,
        "keyLength": 32,
        "keyPrefix": "00",
    }
    challenge = AltchaChallenge.from_challenge(
        {"parameters": params, "signature": "cafebabe"}
    )
    check("v3 parsed as version 3", challenge.version == 3)
    check("v3 counter mode is uint32", challenge.counter_mode == "uint32")
    solution = challenge.solve(solver)
    check("counter is a number", isinstance(solution.counter, int))
    check("key starts with the prefix", solution.derived_key.startswith("00"),
          solution.derived_key)
    check("key matches hashlib",
          solution.derived_key == kdf(NONCE, SALT, 2, solution.counter, "uint32"))
    check("solution verifies", solution.verify(solver))
    check("verify accepts a prefix-only check",
          solver.altcha_verify(NONCE, SALT, 2, 32, "00", solution.counter, None))
    check("verify rejects a wrong counter", not solver.altcha_verify(
        NONCE, SALT, 2, 32, "00", solution.counter + 1, solution.derived_key))
    check("verify rejects a tampered key", not solver.altcha_verify(
        NONCE, SALT, 2, 32, "00", solution.counter,
        "ff" + solution.derived_key[2:]))
    check("verify rejects a wrong prefix", not solver.altcha_verify(
        NONCE, SALT, 2, 32, "ff", solution.counter, solution.derived_key))

    payload = solution.payload()
    check("payload keeps the issued parameters",
          payload["challenge"]["parameters"] == params)
    check("payload keeps the signature",
          payload["challenge"]["signature"] == "cafebabe")
    check("payload solution counter", payload["solution"]["counter"] == solution.counter)
    check("payload solution key",
          payload["solution"]["derivedKey"] == solution.derived_key)
    decoded = json.loads(base64.b64decode(solution.payload_base64()))
    check("base64 payload round-trips", decoded == payload)

    # Odd-length prefix: the last nibble is the high half of the next byte.
    odd = AltchaChallenge.from_challenge({
        "parameters": {**params, "cost": 1, "keyPrefix": "abc"},
    })
    odd_solution = odd.solve(solver)
    check("odd prefix matched", odd_solution.derived_key.startswith("abc"))
    check("odd prefix verifies", odd_solution.verify(solver))
    check("odd prefix has the documented key length",
          len(odd_solution.derived_key) == 64)

    # A wrapped widget payload (challenge + solution) parses too.
    wrapped = AltchaChallenge.from_challenge(payload)
    check("wrapped payload parses", wrapped.parameters == params)

    # Decimal counters for the same challenge must agree with the equation.
    string_params = {**params, "cost": 3}
    string_challenge = AltchaChallenge.from_challenge({"parameters": string_params})
    string_challenge.counter_mode = "string"
    string_solution = string_challenge.solve(solver)
    check("string-mode key matches hashlib",
          string_solution.derived_key == kdf(
              NONCE, SALT, 3, string_solution.counter, "string"))
    check("string-mode solution verifies", string_solution.verify(solver))


def test_v1(solver: AnubisSolver) -> None:
    print("v1 wire format")
    salt_text = "altcha-v1-test?expires=1893456000"
    number = 37
    digest = hashlib.sha256(salt_text.encode() + str(number).encode()).hexdigest()
    challenge = AltchaChallenge.from_challenge({
        "algorithm": "SHA-256",
        "challenge": digest,
        "salt": salt_text,
        "signature": "deadbeef",
    })
    check("v1 parsed as version 1", challenge.version == 1)
    check("v1 counter is decimal text", challenge.counter_mode == "string")
    check("v1 nonce is the salt's bytes",
          challenge.nonce_hex == salt_text.encode().hex())
    check("v1 has no salt bytes", challenge.salt_hex == "")

    solution = challenge.solve(solver)
    check("v1 finds the number", solution.counter == number, str(solution.counter))
    check("v1 key equals the challenge", solution.derived_key == digest)
    check("v1 solution verifies", solution.verify(solver))

    payload = solution.payload()
    check("v1 payload number", payload["number"] == number)
    check("v1 payload salt", payload["salt"] == salt_text)
    check("v1 payload challenge", payload["challenge"] == digest)
    check("v1 payload signature", payload["signature"] == "deadbeef")
    check("v1 payload has took", "took" in payload)
    decoded = json.loads(base64.b64decode(solution.payload_base64()))
    check("v1 base64 payload round-trips", decoded == payload)


def test_errors(solver: AnubisSolver) -> None:
    print("errors")
    for algorithm in ("ARGON2ID", "SCRYPT", "PBKDF2/SHA-256", "SHA-512"):
        try:
            AltchaChallenge.from_challenge({
                "parameters": {
                    "algorithm": algorithm, "nonce": NONCE, "salt": SALT,
                    "cost": 1, "keyLength": 32, "keyPrefix": "00",
                },
            })
            check(f"{algorithm} is rejected", False)
        except UnsupportedAlgorithm:
            check(f"{algorithm} is rejected", True)

    try:
        AltchaChallenge.from_challenge({"parameters": {"algorithm": "SHA-256"}})
        check("a challenge without a nonce is rejected", False)
    except Exception as exc:  # ChallengeError
        check("a challenge without a nonce is rejected",
              type(exc).__name__ == "ChallengeError")

    # A 6-byte prefix is ~2^48 hashes; a 100 ms budget must give up.
    try:
        solver.altcha_solve(NONCE, SALT, 1, 32, "000000000000", False,
                            2, 100.0)
        check("the budget stops the search", False)
    except SolverError as exc:
        check("the budget stops the search", "no solution" in str(exc).lower(),
              str(exc))

    try:
        solver.altcha_solve(NONCE, SALT, 1, 32, "", False, 1, 0.0)
        check("an empty prefix is an argument error", False)
    except SolverError as exc:
        check("an empty prefix is an argument error",
              "invalid argument" in str(exc).lower(), str(exc))


def test_cli(solver: AnubisSolver) -> None:
    print("CLI (--altcha FILE)")
    params = {
        "algorithm": "SHA-256",
        "nonce": NONCE,
        "salt": SALT,
        "cost": 2,
        "keyLength": 32,
        "keyPrefix": "00",
    }
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "challenge.json"
        path.write_text(json.dumps({"parameters": params, "signature": "cafebabe"}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = _main(["--altcha", str(path), "--threads", "2"])
        text = out.getvalue().strip()
        check("CLI returns 0", rc == 0)
        lines = text.splitlines()
        body = json.loads("\n".join(lines[:-1]))
        check("CLI prints a v3 payload", "solution" in body and "challenge" in body)
        check("CLI payload key starts with the prefix",
              body["solution"]["derivedKey"].startswith("00"))
        check("CLI base64 line decodes to the payload",
              json.loads(base64.b64decode(lines[-1])) == body)


def test_live(solver: AnubisSolver) -> None:
    base = os.environ.get("ALTCHA_URL")
    if not base:
        print("live: skipped (set ALTCHA_URL to fetch a real /api/challenge)")
        return
    import requests

    print(f"live against {base}")
    resp = requests.get(base.rstrip("/") + ALTCHA_CHALLENGE_PATH, timeout=15)
    resp.raise_for_status()
    challenge = AltchaChallenge.from_challenge(resp.json())
    solution = challenge.solve(solver, budget_ms=30_000)
    check("live challenge solved", solution.derived_key.startswith(
        challenge.key_prefix.lower()))
    check("live solution verifies", solution.verify(solver))


def main() -> int:
    solver = AnubisSolver()
    print(f"Altcha via {solver._native.lib._name}")  # noqa: SLF001 - diagnostic only
    test_kdf(solver)
    test_solve(solver)
    test_v1(solver)
    test_errors(solver)
    test_cli(solver)
    test_live(solver)
    if FAILS:
        print(f"\n{FAILS} failure(s)")
        return 1
    print("\nall Altcha checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
