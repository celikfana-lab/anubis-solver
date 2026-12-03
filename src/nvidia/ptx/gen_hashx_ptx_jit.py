#!/usr/bin/env python3
"""Generate a program-specialized HashX kernel in PTX.

`gen_hashx_ptx.py` emits an *interpreter*: the 512-instruction HashX program
lives in global memory, `r[0..7]` lives in local memory because the register
index is data, and every instruction pays a load, a dispatch tree and a store.

This generator is the other half of the same idea as the SASS JIT: the program
is fixed for a whole challenge, so it is unrolled into straight-line PTX with
the eight 64-bit virtual registers in real registers. One thread still hashes
one nonce; there is no program array, no local memory and no dispatch.

The branch opcode is the only control flow. HashX emits 16 blocks, each with a
`TARGET` at the start and a `BRANCH` 16 instructions later; a taken branch jumps
back to that target once per hash (a global `branch_enable` flag makes sure it
can happen at most once). Because the target is a compile-time constant, the
body between target+1 and the branch is emitted a second time behind a
per-thread predicate, which is exactly what the CUDA and TPU kernels do.

Entry point, ABI and results struct are identical to `hashx_interp.ptx`, so the
same loader can drive either kernel:

    hashx_kernel(u64 k0..k3, u64 prog_ptr, u32 code_size, u32 difficulty,
                 u32 base, u32 count, u64 results_ptr)

`prog_ptr` and `code_size` are ignored by the JIT (the program is baked in).

    python3 gen_hashx_ptx_jit.py --seed-hex 000102... > hashx_jit.ptx
    python3 gen_hashx_ptx_jit.py --prog-json program.json --out hashx_jit.ptx
"""

import argparse
import ctypes
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, "libhashx_shim.so")
MAX_INSTR = 512


def _build_shim():
    src = os.path.join(HERE, "hashx_shim.c")
    ref = os.path.join(HERE, "..", "..", "hashx", "hashx.c")
    r = subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", SHIM, ref, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("shim build failed:\n" + r.stderr)


def export_program(data):
    """Return (keys, prog, instructions) for seed bytes `data`."""
    if not os.path.exists(SHIM):
        _build_shim()
    lib = ctypes.CDLL(SHIM)
    lib.hx_shim_init.restype = ctypes.c_int
    lib.hx_shim_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                 ctypes.POINTER(ctypes.c_void_p),
                                 ctypes.POINTER(ctypes.c_size_t)]
    lib.hx_shim_export.restype = ctypes.c_int
    lib.hx_shim_export.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]

    st = ctypes.c_void_p()
    sz = ctypes.c_size_t()
    if lib.hx_shim_init(data, len(data), ctypes.byref(st),
                        ctypes.byref(sz)) != 0:
        raise SystemExit("hashx_init rejected the seed")
    keys = (ctypes.c_uint64 * 4)()
    prog = (ctypes.c_uint32 * (4 * MAX_INSTR))()
    cnt = ctypes.c_uint32(0)
    if lib.hx_shim_export(st, sz, keys, prog, ctypes.byref(cnt)) != 0:
        raise SystemExit("hashx_export failed")
    return list(keys), list(prog)[:4 * cnt.value], cnt.value


def sext64(imm):
    """The 64-bit value the interpreter gets from sign_extend_2s_compl(imm)."""
    v = imm & 0xFFFFFFFF
    if v & 0x80000000:
        v -= 1 << 32
    return v & 0xFFFFFFFFFFFFFFFF


class Emit:
    def __init__(self):
        self.out = []

    def __call__(self, s=""):
        self.out.append(s)


def sipround(e, v, t):
    def rotl(dst, n):
        e("    shl.b64 %s, %s, %d;" % (t[0], dst, n))
        e("    shr.u64 %s, %s, %d;" % (t[1], dst, 64 - n))
        e("    or.b64 %s, %s, %s;" % (dst, t[0], t[1]))

    v0, v1, v2, v3 = v
    e("    add.u64 %s, %s, %s;" % (v0, v0, v1))
    e("    add.u64 %s, %s, %s;" % (v2, v2, v3))
    rotl(v1, 13)
    rotl(v3, 16)
    e("    xor.b64 %s, %s, %s;" % (v1, v1, v0))
    e("    xor.b64 %s, %s, %s;" % (v3, v3, v2))
    rotl(v0, 32)
    e("    add.u64 %s, %s, %s;" % (v2, v2, v1))
    e("    add.u64 %s, %s, %s;" % (v0, v0, v3))
    rotl(v1, 17)
    rotl(v3, 21)
    e("    xor.b64 %s, %s, %s;" % (v1, v1, v2))
    e("    xor.b64 %s, %s, %s;" % (v3, v3, v0))
    rotl(v2, 32)


def generate(keys, prog, instructions, target="sm_75", version="7.5",
             name="hashx_kernel"):
    """Return PTX text for one exported HashX program."""
    if instructions == 0 or instructions > MAX_INSTR:
        raise ValueError("bad instruction count %r" % instructions)
    if len(prog) < 4 * instructions:
        raise ValueError("program is short")

    e = Emit()
    V = ["%v0", "%v1", "%v2", "%v3"]
    R = ["%%r%d" % i for i in range(8)]
    K = ["%%k%d" % i for i in range(4)]
    H = ["%%h%d" % i for i in range(8)]
    t = ("%ta", "%tb")

    e("/*")
    e(" * hashx_jit.ptx -- HashX proof-of-work, program-specialized (complete).")
    e(" *")
    e(" * Generated by gen_hashx_ptx_jit.py; do not edit by hand.")
    e(" *")
    e(" * The %d-instruction HashX program is unrolled: r[0..7] are real" %
      instructions)
    e(" * 64-bit registers, the branch target is a compile-time label, and the")
    e(" * second pass of a taken branch is emitted behind a predicate.")
    e(" *")
    e(" *   results: u32 count; u32 pad[3]; u32 nonces[8]; u32 hashes[8][8];")
    e(" */")
    e("")
    e(".version %s" % version)
    e(".target %s" % target)
    e(".address_size 64")
    e("")
    e(".visible .entry %s(" % name)
    e("    .param .u64 k0, .param .u64 k1, .param .u64 k2, .param .u64 k3,")
    e("    .param .u64 prog_ptr,")
    e("    .param .u32 code_size,")
    e("    .param .u32 difficulty,")
    e("    .param .u32 base,")
    e("    .param .u32 count,")
    e("    .param .u64 results_ptr")
    e(") {")
    e("    .reg .pred %p, %q, %pbe;")
    e("    .reg .u32 %nt, %ct, %tx, %idx, %nonce32, %difficulty;")
    e("    .reg .u32 %base, %count, %res, %slot, %total, %lz;")
    e("    .reg .u32 %h0, %h1, %h2, %h3, %h4, %h5, %h6, %h7, %zero;")
    e("    .reg .u32 %t0;")
    e("    .reg .u64 %k0, %k1, %k2, %k3, %results;")
    e("    .reg .u64 %v0, %v1, %v2, %v3, %ta, %tb;")
    e("    .reg .u64 %r0, %r1, %r2, %r3, %r4, %r5, %r6, %r7;")
    e("    .reg .u64 %nonce, %ad, %off;")
    e("    .reg .u64 %w0, %w1, %w2, %w3;")
    e("")
    for i, k in enumerate(("k0", "k1", "k2", "k3")):
        e("    ld.param.u64 %%%s, [%s];" % (k, k))
    e("    ld.param.u32 %difficulty, [difficulty];")
    e("    ld.param.u32 %base, [base];")
    e("    ld.param.u32 %count, [count];")
    e("    ld.param.u64 %results, [results_ptr];")
    e("")
    e("    mov.u32 %nt, %ntid.x;")
    e("    mov.u32 %ct, %ctaid.x;")
    e("    mov.u32 %tx, %tid.x;")
    e("    mad.lo.u32 %idx, %ct, %nt, %tx;")
    e("    setp.ge.u32 %p, %idx, %count;")
    e("    @%p bra BB_DONE;")
    e("    add.u32 %nonce32, %base, %idx;")
    e("    cvt.u64.u32 %nonce, %nonce32;")
    e("")
    e("    /* ---- expand r[0..7]: SipHash(key, nonce) ---- */")
    e("    mov.u64 %v0, %k0;")
    e("    mov.u64 %v1, %k1;")
    e("    mov.u64 %v2, %k2;")
    e("    mov.u64 %v3, %k3;")
    e("    xor.b64 %v1, %v1, 0xee;")
    e("    xor.b64 %v3, %v3, %nonce;")
    sipround(e, V, t)
    sipround(e, V, t)
    e("    xor.b64 %v0, %v0, %nonce;")
    e("    xor.b64 %v2, %v2, 0xee;")
    for _ in range(4):
        sipround(e, V, t)
    for i in range(4):
        e("    mov.u64 %s, %s;" % (R[i], V[i]))
    e("    xor.b64 %v1, %v1, 0xdd;")
    for _ in range(4):
        sipround(e, V, t)
    for i in range(4):
        e("    mov.u64 %s, %s;" % (R[4 + i], V[i]))
    e("")
    e("    mov.u32 %zero, 0;")
    e("    setp.eq.u32 %pbe, %zero, %zero;")
    e("    mov.u32 %res, 0;")
    e("")

    # ---- the program, unrolled -------------------------------------
    # The replay is a back-edge, not a second copy: a taken branch jumps to
    # the block start with %pbe true, and the clear-on-take makes the second
    # pass fall through. That removes the duplicated body (31% of the program
    # instructions) and the unconditional jump over it on every nonce.
    target_idx = 0
    if instructions and prog[0] != 9:
        e("BB_TGT_0:")
    for i in range(instructions):
        op, dst, src, imm = prog[4 * i:4 * i + 4]
        if op == 9:                                  # TARGET
            target_idx = i
            e("BB_TGT_%d:" % i)
            continue
        if op == 10:                                 # BRANCH
            lab = "BB_TGT_%d" % target_idx
            e("    /* %d: BRANCH -> %d */" % (i, target_idx))
            e("    and.b32 %%t0, %%res, 0x%08x;" % (imm & 0xFFFFFFFF))
            e("    setp.eq.u32 %p, %t0, 0;")
            e("    and.pred %p, %p, %pbe;")
            e("    @%p xor.pred %pbe, %pbe, %pbe;")
            e("    @%%p bra %s;" % lab)
            continue
        _emit_op(e, prog[4 * i:4 * i + 4], R, H, t, replay=False)

    e("")
    e("    /* ---- finalise: feed-forward, two SipRounds, xor halves ---- */")
    for i, k in ((0, 0), (1, 1), (6, 2), (7, 3)):
        e("    add.u64 %s, %s, %s;" % (R[i], R[i], K[k]))
    for base in (0, 4):
        for i in range(4):
            e("    mov.u64 %s, %s;" % (V[i], R[base + i]))
        sipround(e, V, t)
        for i in range(4):
            e("    mov.u64 %s, %s;" % (R[base + i], V[i]))
    for i in range(4):
        e("    xor.b64 %s, %s, %s;" % ("%%w%d" % i, R[i], R[4 + i]))
    e("")
    e("    /* ---- digest words, big-endian, and the leading-zero count ---- */")
    # Cheap reject: the common nonce fails on its first word, so unpack h0,
    # test it, and only then pay for the other six words and the clz chain.
    e("    mov.b64 {%h0, %h1}, %w0;")
    e("    prmt.b32 %h0, %h0, %zero, 0x0123;")
    e("    clz.b32 %lz, %h0;")
    e("    setp.lt.u32 %p, %lz, %difficulty;")
    e("    setp.ne.u32 %q, %lz, 32;")
    e("    and.pred %p, %p, %q;")
    e("    @%p bra BB_DONE;")
    e("    mov.u32 %total, %lz;")
    e("    setp.eq.u32 %p, %lz, 32;")
    e("    prmt.b32 %h1, %h1, %zero, 0x0123;")
    e("    clz.b32 %lz, %h1;")
    e("    setp.eq.u32 %q, %lz, 32;")
    e("    and.pred %p, %p, %q;")
    e("    @%p add.u32 %total, %total, %lz;")
    for i in range(1, 4):
        e("    mov.b64 {%%h%d, %%h%d}, %%w%d;" % (2 * i, 2 * i + 1, i))
        for h in (H[2 * i], H[2 * i + 1]):
            e("    prmt.b32 %s, %s, %%zero, 0x0123;" % (h, h))
            e("    clz.b32 %%lz, %s;" % h)
            e("    setp.eq.u32 %q, %lz, 32;")
            e("    and.pred %p, %p, %q;")
            e("    @%p add.u32 %total, %total, %lz;")
    e("    setp.ge.u32 %p, %total, %difficulty;")
    e("    @!%p bra BB_DONE;")
    e("")
    e("    /* ---- a hit: at most eight slots ---- */")
    e("    atom.global.add.u32 %slot, [%results], 1;")
    e("    setp.lt.u32 %p, %slot, 8;")
    e("    @!%p bra BB_DONE;")
    e("    mul.wide.u32 %off, %slot, 32;")
    e("    add.u64 %ad, %results, %off;")
    e("    st.global.v4.u32 [%%ad+48], {%s, %s, %s, %s};" % tuple(H[0:4]))
    e("    st.global.v4.u32 [%%ad+64], {%s, %s, %s, %s};" % tuple(H[4:8]))
    e("    mul.wide.u32 %off, %slot, 4;")
    e("    add.u64 %ad, %results, %off;")
    e("    st.global.u32 [%ad+16], %nonce32;")
    e("")
    e("BB_DONE:")
    e("    ret;")
    e("}")
    return "\n".join(e.out) + "\n"


def _emit_op(e, ins, R, H, t, replay):
    """One HashX instruction. `replay` means branch_enable is already false."""
    op, dst, src, imm = ins
    d, s = R[dst & 7], R[src & 7]
    imm32 = imm & 0xFFFFFFFF
    if op == 0:                                      # UMULH_R
        e("    mul.hi.u64 %s, %s, %s;" % (d, d, s))
        e("    cvt.u32.u64 %%res, %s;" % d)
    elif op == 1:                                    # SMULH_R
        e("    mul.hi.s64 %s, %s, %s;" % (d, d, s))
        e("    cvt.u32.u64 %%res, %s;" % d)
    elif op == 2:                                    # MUL_R
        e("    mul.lo.u64 %s, %s, %s;" % (d, d, s))
    elif op == 3:                                    # SUB_R
        e("    sub.u64 %s, %s, %s;" % (d, d, s))
    elif op == 4:                                    # XOR_R
        e("    xor.b64 %s, %s, %s;" % (d, d, s))
    elif op == 5:                                    # ADD_RS
        sh = imm32 & 63
        if sh == 0:
            e("    add.u64 %s, %s, %s;" % (d, d, s))
        else:
            e("    shl.b64 %%ta, %s, %d;" % (s, sh))
            e("    add.u64 %s, %s, %%ta;" % (d, d))
    elif op == 6:                                    # ROR_C
        sh = imm32 & 63
        if sh != 0:
            e("    shr.u64 %%ta, %s, %d;" % (d, sh))
            e("    shl.b64 %%tb, %s, %d;" % (d, 64 - sh))
            e("    or.b64 %s, %%ta, %%tb;" % d)
    elif op == 7:                                    # ADD_C
        e("    add.u64 %s, %s, 0x%016x;" % (d, d, sext64(imm32)))
    elif op == 8:                                    # XOR_C
        e("    xor.b64 %s, %s, 0x%016x;" % (d, d, sext64(imm32)))
    elif op == 9:                                    # TARGET
        pass
    elif op == 10:                                   # BRANCH
        pass                                         # replay: nothing to do
    else:
        raise ValueError("unknown HashX opcode %d" % op)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--seed-hex", help="challenge randomData, hex")
    g.add_argument("--prog-json", help="JSON with keys/prog/instructions")
    ap.add_argument("--out", help="output file (default stdout)")
    ap.add_argument("--target", default="sm_75")
    ap.add_argument("--version", default="7.5")
    args = ap.parse_args(argv)

    if args.seed_hex:
        keys, prog, n = export_program(bytes.fromhex(args.seed_hex))
    else:
        with open(args.prog_json) as f:
            d = json.load(f)
        keys = d["keys"]
        prog = d["prog"]
        n = d["instructions"]

    text = generate(keys, prog, n, target=args.target, version=args.version)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print("wrote %s (%d instructions, %d bytes)" %
              (args.out, n, len(text)), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
