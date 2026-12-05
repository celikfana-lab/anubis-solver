#!/usr/bin/env python3
"""Check the public AnubisSolver.solve_bits() entry point on a fixed vector.

The PS2 port hardcodes the same first nonce/digest for difficulty 12, so a
failure here means the Python API and the console's known-answer table have
drifted apart.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("ANUBIS_NO_TPU", "1")
os.environ.setdefault("ANUBIS_CPU_AFFINITY", "off")

from anubis_solver import AnubisSolver

VECTOR = "0123456789abcdef" * 4
EXPECTED = {
    8: (802, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c"),
    12: (1206, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee"),
    16: (88446, "000081e2b0b9706220737407c47baa30470ac4f670ae1b8a9c5a464e4e01bb68"),
}


def main() -> int:
    solver = AnubisSolver(threads=1)
    failures = 0
    for difficulty in sorted(EXPECTED):
        want_nonce, want_hex = EXPECTED[difficulty]
        nonce, digest, _ = solver.solve_bits(VECTOR, difficulty, threads=1)
        ok = nonce == want_nonce and digest == want_hex
        print(f"{'ok  ' if ok else 'FAIL'} solve_bits d={difficulty} nonce={nonce}")
        if not ok:
            print(f"     want {want_nonce} {want_hex}")
            print(f"     got  {nonce} {digest}")
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
