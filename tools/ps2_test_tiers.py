#!/usr/bin/env python3
"""Print the first nonce and digest for the PS2 test vector at every difficulty.

The PS2 port hardcodes this table (src/sony/ps2/main.c, TEST_ANSWERS), so it can
check a solve without asking a human to compare 64 hex digits on a TV. This
script is how those values were produced; it takes a while at the top tiers.

    python3 tools/ps2_test_tiers.py [--c]

The `--c` form prints the C initializer for src/sony/ps2/main.c.
"""

import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.update(
    ANUBIS_NO_TPU="1",
    ANUBIS_OPENCL="0",
    ANUBIS_CPU_AFFINITY="off",
    ANUBIS_CUDA_MIN_WORK="1e30",
    ANUBIS_L0_MIN_WORK="1e30",
    ANUBIS_VULKAN_MIN_WORK="1e30",
    ANUBIS_PTX_MIN_WORK="1e30",
)

from anubis_solver import AnubisSolver

VECTOR = "0123456789abcdef" * 4


def solve_one(difficulty: int):
    solver = AnubisSolver(threads=1)
    try:
        nonce, digest, _ = solver.solve_bits(VECTOR, difficulty, threads=1)
        return difficulty, nonce, digest
    except Exception as exc:  # no first nonce exists in the 32-bit space
        return difficulty, None, str(exc)


def main() -> int:
    as_c = "--c" in sys.argv[1:]
    with Pool(min(16, os.cpu_count() or 1)) as pool:
        rows = sorted(pool.imap_unordered(solve_one, range(1, 33)))

    if as_c:
        print("static const test_answer_t TEST_ANSWERS[DIFF_MAX + 1] = {")
        for difficulty, nonce, digest in rows:
            if nonce is not None:
                print(f'    [{difficulty}] = {{ {nonce}u, "{digest}" }},')
        print("};")
    else:
        for difficulty, nonce, digest in rows:
            print(f"{difficulty:2d}  {nonce!s:>12}  {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
