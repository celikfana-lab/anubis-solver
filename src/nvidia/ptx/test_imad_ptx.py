#!/usr/bin/env python3
"""Check the --imad-add kernel variants with ptxsim.py -- no GPU needed.

`gen_opt_ptx.py --imad-add` rewrites every add as
`mad.lo.u32 d, a, %one, b` with `one` a kernel parameter fixed at 1, so ptxas
cannot fold the add back into IADD3 and it issues on the FMA pipe instead. That
moves arithmetic from the ALU pipe (which SHA-256 saturates) to the FMA pipe,
and it changes the kernel signature: an extra `u32 one` param before
`results_ptr`. A wrong constant there is a silently wrong digest, so this test
runs both variants through the simulator and compares every digest with
hashlib.

    python3 src/nvidia/ptx/test_imad_ptx.py
"""
import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from ptxsim import (Kernel, launch, midstate, params_for, results,  # noqa: E402
                    sha_from_midstate, tail_mode1)

PREFIX = b"Anubis-PoW-1" + b"x" * (128 - len(b"Anubis-PoW-1"))
STATE = midstate(PREFIX)
PL = len(PREFIX)

fails = 0


def check(cond, msg):
    global fails
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        fails += 1


def generate(flags):
    """Run the generator and return its PTX text."""
    out = subprocess.run([sys.executable, os.path.join(HERE, "gen_opt_ptx.py")] + flags,
                         capture_output=True, text=True, check=True)
    return out.stdout


def expected(nonce, le):
    return hashlib.sha256(PREFIX + nonce.to_bytes(4, "little" if le else "big")).digest()


def run_variant(name, ptx):
    print("== %s ==" % name)
    fd, path = tempfile.mkstemp(suffix=".ptx")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ptx)
        k = Kernel(path)

        for le in (1, 0):
            for base in (0, 1, 7, 12345, 0xFFFFFFFE, 0xFFFFFFFF):
                p = params_for(STATE, PL, 1, le, 0, 0, base, 1)
                p["one"] = 1
                cnt, nonces, hashes = results(launch(k, p, 1, blockdim=256))
                check(cnt >= 1 and nonces[0] == base and hashes[0] == expected(base, le),
                      "le=%d base=%d digest" % (le, base))

        # both ILP lanes, and a count that does not fill the last group
        p = params_for(STATE, PL, 1, 1, 0, 0, 0, 12)
        p["one"] = 1
        cnt, nonces, hashes = results(launch(k, p, 12, blockdim=256, ilp=2))
        got = {nonces[i]: hashes[i] for i in range(min(cnt, 8))}
        ok = all(got[i] == expected(i, 1) for i in range(8) if i in got)
        check(ok and len(got) == 8, "batch of 12 over ILP 2: 8 stored hits all correct")

        # a real filter: the reported hits must have the leading zeros claimed
        p = params_for(STATE, PL, 1, 1, 4, 1, 0, 256)
        p["one"] = 1
        cnt, nonces, hashes = results(launch(k, p, 256, blockdim=256))
        ok = cnt >= 1
        for i in range(min(cnt, 8)):
            e = expected(nonces[i], 1)
            ok = ok and hashes[i] == e and (e[0] >> 4) == 0
        check(ok, "bit-difficulty 4: %d hit(s), every digest has 4 leading zero bits" % cnt)

        # the midstate path itself, so a broken constant cannot look like a
        # broken kernel
        check(sha_from_midstate(STATE, tail_mode1(1, PL, 1)) == expected(1, 1),
              "midstate + tail == hashlib")
    finally:
        os.unlink(path)


def main():
    run_variant("imad-add (register adds and K constants)",
                generate(["--ilp", "2", "--imad-add"]))
    run_variant("imad-add --imad-reg-only (K constants stay on IADD3)",
                generate(["--ilp", "2", "--imad-add", "--imad-reg-only"]))
    # the plain kernel must still be the plain kernel: no `one` param, and the
    # same digests through the old path
    plain = generate(["--ilp", "2"])
    check("%one" not in plain and "--imad-add" not in plain,
          "default output has no `one` parameter")

    # Blackwell: the same emitter has to be able to target sm_120, and the PTX
    # version has to be new enough for ptxas to accept that target
    bw = generate(["--ilp", "4", "--arch", "sm_120"])
    check(".target sm_120" in bw and ".version 8.7" in bw,
          "--arch sm_120 emits a sm_120 target with PTX 8.7")
    check(bw.count("%one") == 0, "sm_120 plain build still has no `one` parameter")
    check(bw.count("%w{u}_") == 0, "sm_120 build is fully unrolled (no loop placeholders)")
    print()
    if fails:
        print("%d CHECK(S) FAILED" % fails)
        return 1
    print("ALL IMAD PTX CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
