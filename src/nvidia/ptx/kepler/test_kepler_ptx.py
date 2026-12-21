#!/usr/bin/env python3
"""Offline check for the Kepler-retargeted SHA-256 PoW PTX.

Runs the kernel in ptxsim.py and compares every reported digest against
hashlib, exactly like test_ptx.py does for sm_75. Additionally asserts that
the header is Kepler-legal and that the body contains no instruction Kepler
does not have.

    python3 src/nvidia/ptx/kepler/test_kepler_ptx.py
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PTX_DIR = os.path.dirname(HERE)
sys.path.insert(0, PTX_DIR)

from ptxsim import (Kernel, launch, midstate, params_for, results,
                    sha_from_midstate, tail_mode0, tail_mode1)  # noqa: E402
from mk_kepler_ptx import audit  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        fails += 1


def run(arch):
    path = os.path.join(HERE, "sha256_pow_%s.ptx" % arch)
    if not os.path.exists(path):
        print("missing %s -- run mk_kepler_ptx.py first" % path)
        return False
    text = open(path).read()

    print("== %s header ==" % arch)
    check(re.search(r"^\.version 6\.5$", text, re.M) is not None,
          ".version 6.5 (accepted by CUDA 10.2 ptxas and the 470.x JIT)")
    check(re.search(r"^\.target %s$" % arch, text, re.M) is not None,
          ".target %s" % arch)
    check(re.search(r"^\.address_size 64$", text, re.M) is not None,
          ".address_size 64")
    check(not audit(text), "no sm_70+ / sm_60+ only instructions")

    prefix = (b"anubis-kepler-selftest: " * 8)[:128]
    assert len(prefix) == 128
    st = midstate(prefix)
    pl = len(prefix)

    def exp0(n):
        return hashlib.sha256(prefix + str(n).encode()).digest()

    def exp1(n, le):
        return hashlib.sha256(
            prefix + n.to_bytes(4, "little" if le else "big")).digest()

    print("== midstate path vs hashlib ==")
    for n in (0, 1, 99, 100):
        check(sha_from_midstate(st, tail_mode0(n, pl)) == exp0(n),
              "mode0 %d" % n)
    for le in (1, 0):
        for n in (0, 1, 12345):
            check(sha_from_midstate(st, tail_mode1(n, pl, le)) == exp1(n, le),
                  "mode1 le=%d %d" % (le, n))

    print("== kernel, mode 1 (sha256 tier) ==")
    k = Kernel(path)
    for le in (1, 0):
        for base in (0, 1, 12345, 0xFFFFFFFE):
            p = params_for(st, pl, 1, le, 0, 0, base, 1)
            gm = launch(k, p, 1, blockdim=256)
            cnt, nonces, hashes = results(gm)
            check(cnt >= 1 and nonces[0] == base and hashes[0] == exp1(base, le),
                  "le=%d base=%d" % (le, base))

    print("== kernel, mode 0 (fast/slow, decimal nonce) ==")
    for base in (0, 7, 10, 99, 100, 123456, 4294967295):
        p = params_for(st, pl, 0, 1, 0, 0, base, 1)
        gm = launch(k, p, 1, blockdim=256)
        cnt, nonces, hashes = results(gm)
        check(cnt >= 1 and nonces[0] == base and hashes[0] == exp0(base),
              "base=%d" % base)
    return True


ok30 = run("sm_30")
ok35 = run("sm_35")
print("\n%s" % ("FAILED: %d" % fails if fails else "all Kepler PTX checks passed"))
sys.exit(1 if fails or not (ok30 and ok35) else 0)
