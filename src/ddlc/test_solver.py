#!/usr/bin/env python
"""Known-answer checks for the pure-Python solver in ddlc_payload.py.

The vectors are the same ones as anubis-solver's tests/test_solve_bits.py, so
the in-game solver and the C library agree on nonce, digest, byte order and the
leading-zero-bit rule.  Runs on Python 2.7 (including the copy shipped with
DDLC under Wine) and Python 3.
"""

from __future__ import print_function

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ddlc_payload as ddlc

VECTOR = "0123456789abcdef" * 4
EXPECTED = (
    (8, 802, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c",
     "22030000"),
    (12, 1206, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee",
     "b6040000"),
    (16, 88446, "000081e2b0b9706220737407c47baa30470ac4f670ae1b8a9c5a464e4e01bb68",
     "7e590100"),
)


def main():
    failures = 0

    for difficulty, want_nonce, want_digest, want_nonce_hex in EXPECTED:
        search = ddlc.Sha256Search(VECTOR, difficulty)
        while not search.found:
            search.step(0.02)
        ok = (
            search.nonce == want_nonce
            and search.digest_hex == want_digest
            and search.nonce_hex == want_nonce_hex
            and search.code == want_digest
            and search.challenge_nonce == VECTOR + want_nonce_hex
            and search.progress == 1.0
        )
        print("%s d=%d nonce=%d digest=%s code=%s" % (
            "ok  " if ok else "FAIL", difficulty, search.nonce,
            search.digest_hex[:16] + "...", search.code[:16] + "..."))
        if not ok:
            failures += 1
            print("     want nonce=%d digest=%s nonce_hex=%s" % (
                want_nonce, want_digest, want_nonce_hex))
            print("     got  nonce=%d digest=%s nonce_hex=%s" % (
                search.nonce, search.digest_hex, search.nonce_hex))

    # Validation.
    for good in ("00", "abcd", VECTOR.upper(), " " + VECTOR + "\n"):
        if not ddlc.is_valid_challenge(good):
            print("FAIL valid challenge rejected: %r" % (good,))
            failures += 1
    for bad in ("", "0", "xyz", "ab cd", "0x00"):
        if ddlc.is_valid_challenge(bad):
            print("FAIL invalid challenge accepted: %r" % (bad,))
            failures += 1

    # Big-endian branch: last byte < 0x80.
    be_vector = "0123456789abcdef" * 3 + "0123456789abcd01"
    search = ddlc.Sha256Search(be_vector, 8)
    while not search.found:
        search.step(0.02)
    if search.little_endian:
        print("FAIL big-endian vector selected little-endian nonce")
        failures += 1
    elif search.nonce_hex != ddlc.nonce_hex(search.nonce, False):
        print("FAIL big-endian nonce hex mismatch")
        failures += 1
    else:
        print("ok   big-endian nonce=%d nonce_hex=%s" % (search.nonce, search.nonce_hex))

    print("FAILURES=%d" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
