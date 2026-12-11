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


def kdf_alg(algorithm: str, nonce_hex: str, salt_hex: str, cost: int,
            counter: int, mode: str, key_length: int = 32) -> str:
    """The Altcha equation, independently of the C library.

    Each round hashes the full previous digest; the key is cut only at the
    end. That is what makes SHA-384/512 differ from SHA-256 beyond the
    digest length.
    """
    name = f"sha{algorithm.split('-')[1]}"
    size = 32 if name == "sha256" else 48 if name == "sha384" else 64
    data = bytes.fromhex(salt_hex) + bytes.fromhex(nonce_hex)
    data += counter.to_bytes(4, "big") if mode == "uint32" else str(counter).encode()
    digest = hashlib.new(name, data).digest()
    for _ in range(max(1, cost) - 1):
        digest = hashlib.new(name, digest).digest()
    return digest[: min(key_length, size)].hex()


def kdf(nonce_hex: str, salt_hex: str, cost: int, counter: int, mode: str,
        key_length: int = 32) -> str:
    return kdf_alg("SHA-256", nonce_hex, salt_hex, cost, counter, mode, key_length)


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


# The SHA-384/512 vectors below are the ones altcha 3.8.0 checks in
# tests/algorithms/sha.test.ts (the altcha-lib fixtures). The keyLength=32
# ones pin the chaining rule: cost=10 hashes the full 48/64-byte digest nine
# times, and only then truncates.
SHA_VECTORS = [
    ("SHA-384", NONCE, SALT, 1, 48, 123,
     "ec783f5767a962569850411504cd657ecd2eeef3219fc36036268c2ee8dd56b7"
     "f36f6899a37268634054c7e1267087a4"),
    ("SHA-512", NONCE, SALT, 1, 64, 123,
     "ed80526e1213f18539b9898556519535bc08bcc7e4d867e88988f3f3050795f0"
     "f7f606a2215896bf1b9f0a20aa0864958899c537057ef3193788b7abefd8cd21"),
    ("SHA-384", NONCE, SALT, 10, 32, 123,
     "d54f228e73d7c198ca80bbeb113e0b44d27150c5aed3eddfcdfc97aa8a93d4ee"),
    ("SHA-512", NONCE, SALT, 10, 32, 123,
     "5be4ab4723e3130b92ba4264c06b9f9dccd804882fafbb169511f1959a28360a"),
]


def test_sha512(solver: AnubisSolver) -> None:
    print("SHA-384 / SHA-512 (altcha 3.8.0 vectors + hashlib)")
    for alg, nonce, salt, cost, key_len, counter, expected in SHA_VECTORS:
        bits = 384 if alg == "SHA-384" else 512
        got = solver.altcha_derive(nonce, salt, cost, key_len, counter,
                                   algorithm=bits)
        check(f"{alg} derive cost={cost} keyLength={key_len}",
              got == expected == kdf_alg(alg, nonce, salt, cost, counter,
                                         "uint32", key_len),
              f"{got} != {expected}")

    # Every message length around the 128-byte block and the padding edge,
    # checked against hashlib. The counter's four bytes are the tail.
    ok = True
    for n in range(0, 240, 11):
        msg = bytes((i * 37 + 11) & 0xff for i in range(n))
        for bits, digest_len in ((384, 48), (512, 64)):
            want = hashlib.sha384(msg + b"\0\0\0\0").hexdigest()
            if bits == 512:
                want = hashlib.sha512(msg + b"\0\0\0\0").hexdigest()
            got = solver.altcha_derive("", msg.hex(), 1, digest_len, 0,
                                       algorithm=bits)
            ok = ok and got == want
    check("messages across the 128-byte block match hashlib", ok)

    # Solve and verify for both, with an odd-length (nibble) prefix.
    for bits in (384, 512):
        digest_len = bits // 8
        full = solver.altcha_derive(NONCE, SALT, 1, digest_len, 123,
                                    algorithm=bits)
        prefix = full[:5]
        counter, key, _ms = solver.altcha_solve(
            NONCE, SALT, 1, digest_len, prefix, algorithm=bits,
            threads=2, budget_ms=60000.0,
        )
        check(f"SHA-{bits} solve finds the counter", counter == 123,
              str(counter))
        check(f"SHA-{bits} key starts with the prefix",
              key.startswith(prefix), key)
        check(f"SHA-{bits} solution verifies",
              solver.altcha_verify(NONCE, SALT, 1, digest_len, prefix,
                                   counter, key, algorithm=bits))
        check(f"SHA-{bits} wrong key is rejected",
              not solver.altcha_verify(NONCE, SALT, 1, digest_len, prefix,
                                       counter, "00" * digest_len,
                                       algorithm=bits))

    # The challenge object carries the algorithm through solve and payload.
    params = {"algorithm": "SHA-512", "nonce": NONCE, "salt": SALT,
              "cost": 2, "keyLength": 32, "keyPrefix": "0"}
    challenge = AltchaChallenge.from_challenge(
        {"parameters": params, "signature": "cafebabe"})
    check("SHA-512 challenge digest size is 64", challenge.digest_bytes == 64)
    solution = challenge.solve(solver, threads=2)
    check("SHA-512 challenge key matches hashlib",
          solution.derived_key == kdf_alg("SHA-512", NONCE, SALT, 2,
                                          solution.counter, "uint32", 32))
    check("SHA-512 challenge verifies", solution.verify(solver))
    check("SHA-512 payload keeps the algorithm",
          solution.payload()["challenge"]["parameters"]["algorithm"] == "SHA-512")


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


PBKDF2_VECTORS = [
    # altcha 3.8.0's tests/algorithms/pbkdf2.test.ts fixtures
    ("SHA-256", 1, 32,
     "722ede188d41e7a7c9fd5447dca6cbb84e09c15724dbaadfb5bfb37d2cd4effa"),
    ("SHA-256", 2, 32,
     "cba117f9a790022a55589d5008c9f003e49c011ff7fe34fc838788a1825524f7"),
    ("SHA-384", 1, 32,
     "16fa2f9d7433fd956d7bb82745148bd18f44b8e87f8a57b47d1387f589402851"),
    ("SHA-512", 1, 32,
     "d1033a8a8ae79a03ed06bdcfd8ad361aaafc72701c5db9da40fdeecefe3ec41a"),
]


def pbkdf2_kdf(hash_name: str, nonce_hex: str, salt_hex: str, cost: int,
               counter: int, key_length: int) -> str:
    """PBKDF2 with the widget's mapping, independently of the C library."""
    pw = bytes.fromhex(nonce_hex) + counter.to_bytes(4, "big")
    return hashlib.pbkdf2_hmac(
        hash_name, pw, bytes.fromhex(salt_hex), max(1, cost), key_length
    ).hex()


def test_pbkdf2(solver: AnubisSolver) -> None:
    print("PBKDF2/SHA-256|384|512 (altcha 3.8.0 vectors + hashlib)")
    for hash_name, cost, key_len, expected in PBKDF2_VECTORS:
        bits = int(hash_name.split("-")[1])
        got = solver.altcha_derive(NONCE, SALT, cost, key_len, 123,
                                   algorithm=bits, kdf=1)
        check(f"PBKDF2/{hash_name} cost={cost}",
              got == expected == pbkdf2_kdf(hash_name, NONCE, SALT, cost, 123,
                                            key_len),
              f"{got} != {expected}")

    # keyLength is exact for PBKDF2 (crypto.subtle deriveBits), not clamped to
    # the digest, and may need more than one PBKDF2 block.
    ok = True
    for hash_name, bits in (("SHA-256", 256), ("SHA-384", 384),
                            ("SHA-512", 512)):
        for key_len in (1, 16, 20, 32, 48, 64):
            got = solver.altcha_derive(NONCE, SALT, 10, key_len, 123,
                                       algorithm=bits, kdf=1)
            ok = ok and got == pbkdf2_kdf(hash_name, NONCE, SALT, 10, 123,
                                          key_len)
    check("PBKDF2 keyLength 1..64 matches hashlib", ok)

    # The search path and the payload for a real challenge.
    params = {"algorithm": "PBKDF2/SHA-256", "nonce": NONCE, "salt": SALT,
              "cost": 2, "keyLength": 32, "keyPrefix": "0"}
    challenge = AltchaChallenge.from_challenge(
        {"parameters": params, "signature": "cafebabe"})
    check("PBKDF2 challenge kdf is pbkdf2", challenge.kdf == 1)
    solution = challenge.solve(solver, threads=2)
    check("PBKDF2 solution verifies", solution.verify(solver))
    check("PBKDF2 key matches hashlib",
          solution.derived_key == pbkdf2_kdf("SHA-256", NONCE, SALT, 2,
                                             solution.counter, 32))
    check("PBKDF2 payload keeps the algorithm",
          solution.payload()["challenge"]["parameters"]["algorithm"]
          == "PBKDF2/SHA-256")

    # A key longer than the search buffer is rejected at parse time rather
    # than failing deep in the C layer.
    try:
        AltchaChallenge.from_challenge({"parameters": {
            "algorithm": "PBKDF2/SHA-256", "nonce": NONCE, "salt": SALT,
            "cost": 1, "keyLength": 65, "keyPrefix": "00"}})
        check("PBKDF2 keyLength 65 is rejected", False)
    except Exception as exc:
        check("PBKDF2 keyLength 65 is rejected",
              type(exc).__name__ == "ChallengeError")


def test_errors(solver: AnubisSolver) -> None:
    print("errors")
    for algorithm in ("ARGON2ID", "SCRYPT", "PBKDF2/SHA-1", "SHA-1"):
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
    test_sha512(solver)
    test_pbkdf2(solver)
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
