#!/usr/bin/env python3
"""Verify gen_hashx_pf (HashX -> Pufferfish slot-IR) against hashx.c.

No TPU silicon needed. What is checked:

  A. LOWERING (semantic): my slot-IR (pf_sim) reproduces hashx_hash()
     bit-for-bit for real generated HashX programs, 8 parallel lanes at once,
     across several challenges + random nonces. This checks every emitted
     u32/u64 op incl. my verified shift-add u32 multiply, the per-lane branch
     blend, SipHash init/final, and per-lane `enable`.

  B. ENCODING (syntactic): each distinct emitted slot op is encoded by
     libtpu's own encoder without error and produces a 51-byte bundle; the
     scalar-halt terminator encodes; constants synthesized by PfBuilder land
     correctly in simulation.

  C. STATS + PENDING: prints instruction counts and the silicon-pending list.

Builds a tiny hashx shim from src/hashx/hashx.c (like test_hashx_ptx.py).

    python3 test_hashx_pf.py
"""
import ctypes
import os
import random
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pf_sim  # noqa: E402
import gen_hashx_pf as G  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
HASHX_C = os.path.join(REPO, "src", "hashx", "hashx.c")
HASHX_SHIM = os.path.join(REPO, "src", "nvidia", "ptx", "hashx_shim.c")
MAX_INSTR = 512
LANES = 8

passed = failed = 0


def check(ok, what):
    global passed, failed
    if ok:
        passed += 1
        print("ok  ", what)
    else:
        failed += 1
        print("FAIL", what)


def build_shim(tmp):
    shim = os.path.join(tmp, "libhashx_shim.so")
    r = subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", shim,
                        HASHX_C, HASHX_SHIM], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("shim build failed:\n" + r.stderr)
    return shim


class Ref:
    def __init__(self, shim, data):
        self.lib = ctypes.CDLL(shim)
        self.lib.hx_shim_init.restype = ctypes.c_int
        self.lib.hx_shim_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        self.lib.hx_shim_export.restype = ctypes.c_int
        self.lib.hx_shim_export.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
                                            ctypes.POINTER(ctypes.c_uint32)]
        self.lib.hx_shim_hash.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_char_p]
        self.lib.hx_shim_free.argtypes = [ctypes.c_void_p]
        st = ctypes.c_void_p(); sz = ctypes.c_size_t()
        if self.lib.hx_shim_init(data, len(data), ctypes.byref(st), ctypes.byref(sz)) != 0:
            raise SystemExit("hashx_init failed")
        self.state, self.size = st, sz
        keys = (ctypes.c_uint64 * 4)(); prog = (ctypes.c_uint32 * (4 * MAX_INSTR))(); cnt = ctypes.c_uint32(0)
        if self.lib.hx_shim_export(self.state, self.size, keys, prog, ctypes.byref(cnt)) != 0:
            raise SystemExit("hashx_export failed")
        self.keys = list(keys); self.count = cnt.value; self.prog = list(prog)[:4 * self.count]

    def hash(self, nonce):
        out = ctypes.create_string_buffer(32)
        self.lib.hx_shim_hash(self.state, self.size, nonce, out)
        return out.raw

    def close(self):
        self.lib.hx_shim_free(self.state)


def digest_from_regs(regs, outs, lane):
    """w0..w3 u64 LE from my 8 output vregs."""
    words = []
    for i in range(4):
        lo = regs.get(outs[2 * i], [0] * LANES)[lane] & 0xFFFFFFFF
        hi = regs.get(outs[2 * i + 1], [0] * LANES)[lane] & 0xFFFFFFFF
        words.append((lo | (hi << 32)))
    return b"".join(struct.pack("<Q", w) for w in words)


def run_challenge(ref, nonces):
    jr = G.jit(ref.keys, ref.prog, ref.count)
    program = jr.program
    nonce_reg = [n & 0xFFFFFFFF for n in nonces]
    # pad to LANES
    nonce_reg += [0] * (LANES - len(nonce_reg))
    init = {jr.nonce["nonce_lo"]: nonce_reg}
    regs = pf_sim.simulate(program, init, lanes=LANES)
    ok = True
    for lane, nonce in enumerate(nonces):
        got = digest_from_regs(regs, jr.outs, lane)
        want = ref.hash(nonce)
        if got != want:
            ok = False
            print(f"   lane {lane} nonce {nonce}: got {got.hex()} want {want.hex()}")
    return ok, jr


def main():
    base = os.environ.get("TMPDIR") or None
    if base:
        os.makedirs(base, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="hashx_pf_", dir=base)
    shim = build_shim(tmp)

    # ---- A. lowering vs hashx.c --------------------------------------
    rng = random.Random(0xC0FFEE)
    challenges = [b"anubis", b"hashx-pf", bytes(range(32)), os.urandom(24)]
    for ci, data in enumerate(challenges):
        ref = Ref(shim, data)
        nonces = [rng.randrange(0, 1 << 32) for _ in range(LANES)]
        # include small + u32-boundary nonces
        nonces[0] = 0; nonces[1] = 1; nonces[2] = 0xFFFFFFFF
        ok, jr = run_challenge(ref, nonces)
        check(ok, f"challenge {ci}: 8-lane slot-IR digest == hashx.c "
                  f"(count={ref.count}, instr={len(jr.program)})")
        ref.close()

    # ---- B. encoding --------------------------------------------------
    # ground truth anchor (HANDOFF §5): VectorAlu0 case6 dest=1 vx=2 vy=3
    from pf_emit import PfEmitter as _PE
    _em = _PE(); _okb = _em.bundle_for(pf_sim.Insn(pf_sim.VADD, 1, 2, 3))
    check(_okb[0x18:0x20].hex() == "c000002002000000", "vadd dest=1,vx=2,vy=3 -> c0 00 00 20 02 00 00 00 @0x18")

    try:
        from pf_emit import PfEmitter
        ref = Ref(shim, b"anubis")
        ok2, jr = run_challenge(ref, list(range(LANES)))
        em = PfEmitter(); em.program = list(jr.program)
        bundles = em.bundles()
        good = all(isinstance(b, (bytes, bytearray)) and len(b) == 51 for b in bundles)
        check(good, f"every emitted op encodes to a 51-byte pxc bundle ({len(bundles)} ops)")
        img = em.raw_image()
        check(len(img) == 51 * len(jr.program), "raw image = concatenated 51-byte bundles")
        ref.close()
    except Exception as e:  # noqa: BLE001
        check(False, f"encoding check raised {e!r}")

    # ---- C. stats + pending + speed ----------------------------------
    ref = Ref(shim, b"anubis")
    ok3, jr = run_challenge(ref, list(range(LANES)))
    st = jr.stats()
    print("stats:", st)
    print("peak_vregs:", jr.peak_vregs)
    # JIT compile speed + simulated throughput (NOT silicon; see hashx_pjrt mhash_s)
    _t0 = time.perf_counter(); jr2 = G.jit(ref.keys, ref.prog, ref.count); _t1 = time.perf_counter()
    jit_ms = (_t1 - _t0) * 1000.0
    print(f"JIT compile: {jit_ms:.1f} ms  ({len(jr2.program)} instructions emitted)")
    NL = 8
    _t0 = time.perf_counter()
    for _rep in range(3):
        pf_sim.simulate(jr2.program, {jr2.nonce["nonce_lo"]: list(range(NL))}, lanes=NL)
    _t1 = time.perf_counter()
    hashes = NL * 3
    sim_mhash_s = hashes / ((_t1 - _t0)) / 1e6
    print(f"simulated MH/s (pf_sim, NOT silicon): {sim_mhash_s:.4f}  hashes={hashes}")
    print("silicon MH/s: run hashx_pjrt (StableHLO JIT) -> mhash_s, e.g. "
          "hashx_pjrt --lib $LIBTPU --data HEX --difficulty 15 --window 16384 --json")
    print("PENDING_ON_SILICON:")
    for p in jr.pending_on_silicon():
        print("  -", p)
    ref.close()

    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
