#!/usr/bin/env python3
"""Build anubis315.pyc — the Python tier's raw CPython 3.15 bytecode.

The runtime deliverable is a sourceless .pyc: no .py of the solver exists or
is imported.  Run this with CPython 3.15 only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import marshal
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

if sys.version_info[:2] != (3, 15):
    sys.exit(f"src/python needs CPython 3.15 to assemble, got {sys.version.split()[0]}")

import asm315          # noqa: E402
import gen_algos       # noqa: E402
import gen_more        # noqa: E402

WRAPPERS = '''
def wasm_sha256_hash(data, nonce):
    return sha256_hash(data, nonce)

def wasm_sha256_solve(data, difficulty, start, count):
    return sha256_solve(data, difficulty, start, count)

def slow_hash(challenge, nonce):
    return fast_hash(challenge, nonce)

def solve(alg, challenge, difficulty, start, count):
    if alg == "fast":
        return fast_solve(challenge, difficulty, start, count)
    if alg == "slow":
        return slow_solve(challenge, difficulty, start, count)
    if alg == "sha256":
        return sha256_solve(challenge, difficulty, start, count)
    if alg == "wasm-sha256":
        return sha256_solve(challenge, difficulty, start, count)
    if alg == "meatrider":
        return meatrider_solve(challenge, difficulty, start, count)
    if alg == "argon2id":
        return argon2id_solve(challenge, difficulty, start, count)
    if alg == "hashx":
        return hashx_solve(challenge, difficulty, start, count)
    return -1, bytes()
'''


def main() -> int:
    src = (
        gen_algos.full_source()
        + gen_more.blake2b_source()
        + gen_more.hashx_source()
        + gen_more.argon2id_source()
        + WRAPPERS
    )
    code = asm315.compile_source(src, filename="anubis315.pyb")
    blob = marshal.dumps(code)
    header = importlib.util.MAGIC_NUMBER + b"\x00" * 12  # timestamp-based, mtime=0, size=0
    out = HERE / "anubis315.pyc"
    out.write_bytes(header + blob)
    nfunc = sum(1 for c in code.co_consts if hasattr(c, "co_code"))
    print(
        f"{out.name}: {len(header) + len(blob)} bytes, {nfunc} functions, "
        f"module code {len(code.co_code)} bytes, "
        f"source sha256 {hashlib.sha256(src.encode()).hexdigest()[:16]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
