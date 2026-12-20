#!/usr/bin/env python3
"""Generate the gen12lp HashX JIT template library.

The raw-i915 HashX kernel is a SIMD16 interpreter.  This module builds the
pieces of a program-specialized JIT kernel:

  * a static prefix: the prologue and SipHash register expansion from
    `gen_i915_hashx.py`, which leaves the eight HashX registers in r64..r95;
  * a static suffix: the finalization, hit test and result stores;
  * one complete unit per (opcode, dst, src, main/replay) containing the
    immediate move, arithmetic and the MR stores, with the eight HashX
    registers addressed directly in r64..r95 (no opcode decode and no a0
    indirection while the program runs);
  * fixed blobs for initialization and branch bookkeeping.

IGA computes the dependencies inside each unit.  The first instruction of a
unit cannot see the previous unit, so the generator normalizes its SWSB
RegDist: 1 for opcodes 0..4, whose first instruction consumes MR, and 0 for
opcodes 5..8 and the branch unit, which start with a self-contained immediate
move.

The templates are assembled here with Intel IGA and emitted as the checked-in
header `src/i915/hashx_jit_templates.h`.  A normal build therefore still
needs no IGA; only `make i915-kernel` (or this script directly) does.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_i915_hashx as hx  # noqa: E402

# ----------------------------------------------------------------------
# JIT register map (all vector bases are even GRFs and occupy two GRFs)

MR_BASE = 64                       # HashX r[0..7] live here, 4 GRFs each
BE = 12
RESULT = 14
TAKEN = 16
IMMV = 18
SIGN = 20
TMP = 22
# 14 free scratch vector bases.  The wide-multiply helper consumes 12 of
# them, so this is the tightest allocation in the generated program.
SCRATCH = [24, 26, 28, 30, 100, 102, 104, 106, 108,
           112, 114, 116, 118, 124]

# HashX program opcodes
OP_UMULH, OP_SMULH, OP_MUL, OP_SUB, OP_XOR, OP_ADD_RS, OP_ROR, OP_ADD_C, \
    OP_XOR_C, OP_TARGET, OP_BRANCH = range(11)
ARITH_OPS = 9

# ----------------------------------------------------------------------
# instruction helpers


def vec(r, ty="ud"):
    return hx.VEC(r, ty)


def mov_vec(g, d, s):
    g.ins(f"mov (16|M0) r{d}.0<1>:ud {vec(s)}")


def mov_imm(g, d, imm):
    g.ins(f"mov (16|M0) r{d}.0<1>:ud {imm}:ud")


def and_imm_self(g, d, imm):
    g.ins(f"and (16|M0) r{d}.0<1>:ud {vec(d)} {imm}:ud")


def mr(dst):
    return (MR_BASE + 4 * dst, MR_BASE + 4 * dst + 2)


def shl64_var_vec(g, dst, src, nvec, t0, t1, t2, t3):
    """dst = src << (nvec & 63), with vector shift count."""
    mov_vec(g, t0, nvec)
    and_imm_self(g, t0, 63)
    g.ins(f"add (16|M0) r{t1}.0<1>:ud -r{t0}.0<8;8,1>:ud 32:ud")
    and_imm_self(g, t1, 31)
    hx.vcmp(g, "ne", "f0.0", vec(t0), "0:ud", "ud")
    mov_imm(g, t2, 0)
    g.ins(f"(f0.0) mov (16|M0) r{t2}.0<1>:ud 0xFFFFFFFF:ud")
    g.ins(f"shl (16|M0) r{dst[0]}.0<1>:ud {vec(src[0])} r{t0}.0<8;8,1>:d")
    g.ins(f"shr (16|M0) r{t3}.0<1>:ud {vec(src[0])} r{t1}.0<8;8,1>:d")
    g.ins(f"and (16|M0) r{t3}.0<1>:ud {vec(t3)} {vec(t2)}")
    g.ins(f"shl (16|M0) r{dst[1]}.0<1>:ud {vec(src[1])} r{t0}.0<8;8,1>:d")
    g.ins(f"or (16|M0) r{dst[1]}.0<1>:ud {vec(dst[1])} {vec(t3)}")
    hx.vcmp(g, "ge", "f0.1", vec(t0), "32:ud", "ud")
    g.ins(f"(f0.1) mov (16|M0) r{dst[1]}.0<1>:ud {vec(dst[0])}")
    g.ins(f"(f0.1) mov (16|M0) r{dst[0]}.0<1>:ud 0:ud")


def ror64_var_vec(g, dst, src, nvec, t0, t1, t2, t3):
    """dst = rotr64(src, nvec & 63), with vector shift count."""
    mov_vec(g, t0, nvec)
    and_imm_self(g, t0, 63)
    hx.vcmp(g, "ge", "f0.1", vec(t0), "32:ud", "ud")
    and_imm_self(g, t0, 31)
    g.ins(f"add (16|M0) r{t1}.0<1>:ud -r{t0}.0<8;8,1>:ud 32:ud")
    and_imm_self(g, t1, 31)
    hx.vcmp(g, "ne", "f0.0", vec(t0), "0:ud", "ud")
    mov_imm(g, t2, 0)
    g.ins(f"(f0.0) mov (16|M0) r{t2}.0<1>:ud 0xFFFFFFFF:ud")
    g.ins(f"shr (16|M0) r{dst[0]}.0<1>:ud {vec(src[0])} r{t0}.0<8;8,1>:d")
    g.ins(f"shl (16|M0) r{t3}.0<1>:ud {vec(src[1])} r{t1}.0<8;8,1>:d")
    g.ins(f"and (16|M0) r{t3}.0<1>:ud {vec(t3)} {vec(t2)}")
    g.ins(f"or (16|M0) r{dst[0]}.0<1>:ud {vec(dst[0])} {vec(t3)}")
    g.ins(f"shr (16|M0) r{dst[1]}.0<1>:ud {vec(src[1])} r{t0}.0<8;8,1>:d")
    g.ins(f"shl (16|M0) r{t3}.0<1>:ud {vec(src[0])} r{t1}.0<8;8,1>:d")
    g.ins(f"and (16|M0) r{t3}.0<1>:ud {vec(t3)} {vec(t2)}")
    g.ins(f"or (16|M0) r{dst[1]}.0<1>:ud {vec(dst[1])} {vec(t3)}")
    g.ins(f"(f0.1) mov (16|M0) r{t3}.0<1>:ud {vec(dst[0])}")
    g.ins(f"(f0.1) mov (16|M0) r{dst[0]}.0<1>:ud {vec(dst[1])}")
    g.ins(f"(f0.1) mov (16|M0) r{dst[1]}.0<1>:ud {vec(t3)}")


def sign_vector(g):
    """SIGN = sign_extend32(IMMV) as a 32-bit vector (0 or -1)."""
    hx.vcmp(g, "lt", "f0.0", vec(IMMV, "d"), "0:d", "d")
    mov_imm(g, SIGN, 0)
    g.ins(f"(f0.0) mov (16|M0) r{SIGN}.0<1>:ud 0xFFFFFFFF:ud")


# ----------------------------------------------------------------------
# one arithmetic template: inputs MR[dst], MR[src], optional IMMV; result R

def emit_compute(g, op, dst, src):
    D = mr(dst)
    S = mr(src)
    R = (SCRATCH[0], SCRATCH[1])

    if op == OP_UMULH or op == OP_SMULH:
        t = SCRATCH[2:14]
        assert len(t) == 12
        hx.umulh64(g, R, D, S, t)
        if op == OP_SMULH:
            hx.smulh_correct(g, R, D, S, SCRATCH[2], SCRATCH[3],
                             (SCRATCH[4], SCRATCH[5]),
                             (SCRATCH[6], SCRATCH[7]))
    elif op == OP_MUL:
        T0 = (SCRATCH[2], SCRATCH[3])
        T1 = (SCRATCH[4], SCRATCH[5])
        hx.mul_u32_64(g, R[0], R[1], D[0], S[0])
        hx.mul_u32_64(g, T0[0], T0[1], D[1], S[0])
        hx.mul_u32_64(g, T1[0], T1[1], D[0], S[1])
        g.ins(f"add (16|M0) r{R[1]}.0<1>:ud {vec(R[1])} {vec(T0[0])}")
        g.ins(f"add (16|M0) r{R[1]}.0<1>:ud {vec(R[1])} {vec(T1[0])}")
    elif op == OP_SUB:
        hx.vcmp(g, "lt", "f0.0", vec(D[0]), vec(S[0]), "ud")
        g.ins(f"add (16|M0) r{R[0]}.0<1>:ud {vec(D[0])} -{vec(S[0])}")
        g.ins(f"add (16|M0) r{R[1]}.0<1>:ud {vec(D[1])} -{vec(S[1])}")
        g.ins(f"(f0.0) add (16|M0) r{R[1]}.0<1>:ud {vec(R[1])} -1:ud")
    elif op == OP_XOR:
        g.ins(f"xor (16|M0) r{R[0]}.0<1>:ud {vec(D[0])} {vec(S[0])}")
        g.ins(f"xor (16|M0) r{R[1]}.0<1>:ud {vec(D[1])} {vec(S[1])}")
    elif op == OP_ADD_RS:
        SH = (SCRATCH[2], SCRATCH[3])
        t0, t1, t2, t3 = SCRATCH[4], SCRATCH[5], SCRATCH[6], SCRATCH[7]
        shl64_var_vec(g, SH, S, IMMV, t0, t1, t2, t3)
        hx.add64_to(g, R, D, SH)
    elif op == OP_ROR:
        t = SCRATCH[2:7]
        ror64_var_vec(g, R, D, IMMV, t[0], t[1], t[2], t[3])
    elif op == OP_ADD_C:
        sign_vector(g)
        g.ins(f"add (16|M0) r{R[0]}.0<1>:ud {vec(D[0])} {vec(IMMV)}")
        hx.vcmp(g, "lt", "f0.1", vec(R[0]), vec(IMMV), "ud")
        g.ins(f"add (16|M0) r{R[1]}.0<1>:ud {vec(D[1])} {vec(SIGN)}")
        g.ins(f"(f0.1) add (16|M0) r{R[1]}.0<1>:ud {vec(R[1])} 1:ud")
    elif op == OP_XOR_C:
        sign_vector(g)
        g.ins(f"xor (16|M0) r{R[0]}.0<1>:ud {vec(D[0])} {vec(IMMV)}")
        g.ins(f"xor (16|M0) r{R[1]}.0<1>:ud {vec(D[1])} {vec(SIGN)}")
    else:
        raise ValueError("not an arithmetic opcode: %d" % op)


# ----------------------------------------------------------------------
# units and fixed blobs

def emit_init(g):
    mov_imm(g, BE, 1)
    mov_imm(g, RESULT, 0)


def emit_branch(g):
    # TMP = RESULT & IMMV
    g.ins(f"and (16|M0) r{TMP}.0<1>:ud {vec(RESULT)} {vec(IMMV)}")
    hx.vcmp(g, "eq", "f0.0", vec(TMP), "0:ud", "ud")
    mov_imm(g, TAKEN, 0)
    g.ins(f"(f0.0) mov (16|M0) r{TAKEN}.0<1>:ud 1:ud")
    # TAKEN &= BE ; BE ^= TAKEN
    g.ins(f"and (16|M0) r{TAKEN}.0<1>:ud {vec(TAKEN)} {vec(BE)}")
    g.ins(f"xor (16|M0) r{BE}.0<1>:ud {vec(BE)} {vec(TAKEN)}")
    # f1.0 = (TAKEN != 0) for the replay writes
    hx.vcmp(g, "ne", "f1.0", vec(TAKEN), "0:ud", "ud")


def emit_result(g, pred):
    p = "(f1.0) " if pred else ""
    g.ins(f"{p}mov (16|M0) r{RESULT}.0<1>:ud {vec(SCRATCH[0])}")


def emit_dest(g, dst, pred):
    p = "(f1.0) " if pred else ""
    M = mr(dst)
    g.ins(f"{p}mov (16|M0) r{M[0]}.0<1>:ud {vec(SCRATCH[0])}")
    g.ins(f"{p}mov (16|M0) r{M[1]}.0<1>:ud {vec(SCRATCH[1])}")


def emit_unit(g, op, dst, src, pred):
    """One complete HashX instruction: immediate load, compute, result, store.

    IGA sees the whole unit, so every dependency inside it gets an exact SWSB
    annotation.  The only dependency the unit does not see is the previous
    unit's MR write (or the predicate set by a branch); the runtime patches
    the first instruction's RegDist to wait for it where required.
    """
    if op >= OP_ADD_RS:
        mov_imm(g, IMMV, 0)              # placeholder immediate, dword 3
    emit_compute(g, op, dst, src)
    if op <= OP_SMULH:
        emit_result(g, pred)
    emit_dest(g, dst, pred)


def emit_branch_unit(g):
    mov_imm(g, IMMV, 0)                  # placeholder mask, dword 3
    emit_branch(g)


# ----------------------------------------------------------------------
# assembly/IGA plumbing

ASM_HEADER = """// hashx_jit_templates.asm - generated gen12lp HashX JIT snippets.
// Generated by tools/gen_i915_hashx_jit.py.  Do not edit by hand.
// Assemble: iga64 -p 12p1 -Xforce-no-compact -Xauto-deps -a FILE -o OUT
"""


def new_g():
    g = hx.G()
    g.raw(ASM_HEADER)
    return g


def build_prefix_asm():
    g = new_g()
    hx.emit_prologue(g)
    hx.emit_expansion(g)
    return g.text()


def build_finalize_asm():
    g = new_g()
    hx.emit_finalize(g)
    return g.text()


def build_blobs_asm():
    g = new_g()
    for name, fn in (
        ("INIT", emit_init),
        ("BRANCH", emit_branch_unit),
    ):
        g.lab("JIT_" + name)
        fn(g)
    g.lab("JIT_BLOB_END")
    g.ins("nop")
    return g.text()


def build_units_asm():
    g = new_g()
    for op in range(ARITH_OPS):
        for dst in range(8):
            for src in range(8 if op <= OP_ADD_RS else 1):
                for pred in (0, 1):
                    g.lab("JIT_UNIT_%d_%d_%d_%d" % (op, dst, src, pred))
                    emit_unit(g, op, dst, src, bool(pred))
    g.lab("JIT_UNIT_END")
    g.ins("nop")
    return g.text()


def assemble(iga, asm_text, tag):
    tmpdir = Path(os.environ.get("TMPDIR", "/tmp")) / ("hxjit-" + tag)
    tmpdir.mkdir(parents=True, exist_ok=True)
    asm_path = tmpdir / ("t.asm")
    krn_path = tmpdir / ("t.krn")
    asm_path.write_text(asm_text)
    cmd = [iga, "-p", "12p1", "-Xforce-no-compact", "-Xauto-deps",
           "-a", str(asm_path), "-o", str(krn_path)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return krn_path.read_bytes()


def split_by_counts(asm_text, labels, krn):
    """Split a forced-uncompacted kernel by the labels in its source.

    IGA drops unreferenced labels from its disassembly and appends a trailing
    sync.nop, so the reliable split is the instruction count of each labelled
    section.  Every assembly line in these snippets is exactly one 16-byte
    instruction when -Xforce-no-compact is used.
    """
    wanted = set(labels)
    sections = {}
    cur = None
    start = 0
    count = 0
    for line in asm_text.splitlines():
        s = line.strip()
        if not s or s.startswith("//") or s.startswith("#"):
            continue
        if s.endswith(":") and not s.startswith("/*"):
            if cur is not None:
                sections[cur] = (start, count)
            name = s[:-1]
            start = count
            cur = name if name in wanted else None
            continue
        count += 1
    if cur is not None:
        sections[cur] = (start, count)
    missing = [x for x in labels if x not in sections]
    if missing:
        raise SystemExit("missing labels: %s" % missing)
    out = {}
    for name in labels:
        s0, s1 = sections[name]
        out[name] = krn[s0 * 16:s1 * 16]
    return out


def force_first_regdist(data, value, what):
    """Set the first instruction's SWSB RegDist.

    IGA's auto-deps dataflow continues across unit labels, so the first
    instruction can pick up a dependency on the preceding unit in the
    assembly file that is not the dependency it has in the generated kernel.
    The first instruction is the only one whose inputs come from outside the
    unit, so its SWSB byte is normalized here:

      * 1 for units that consume MR (or PRE, or the branch predicate) first;
      * 0 for units that start with a self-contained immediate move.

    RegDist 1 means "wait for the immediately preceding instruction"; the EU
    is in-order, so that also covers every earlier writer.
    """
    b = bytearray(data)
    if len(b) < 16:
        raise SystemExit("%s: unexpected empty snippet" % what)
    b[1] = value
    return bytes(b)


# ----------------------------------------------------------------------
# C header writer

def c_array(name, data):
    lines = ["static const unsigned char %s[%d] = {" % (name, len(data))]
    for i in range(0, len(data), 12):
        chunk = ", ".join("0x%02x" % b for b in data[i:i + 12])
        lines.append("    " + chunk + ",")
    lines.append("};")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--iga", default=os.environ.get("IGA64") or shutil.which("iga64"))
    ap.add_argument("--out", default=str(ROOT / "src/i915/hashx_jit_templates.h"))
    args = ap.parse_args(argv)
    if not args.iga:
        raise SystemExit("gen_i915_hashx_jit: iga64 not found; install libigc2-tools")

    prefix = assemble(args.iga, build_prefix_asm(), "prefix")
    finalize = assemble(args.iga, build_finalize_asm(), "finalize")

    blobs_asm = build_blobs_asm()
    blobs = split_by_counts(blobs_asm,
                            ["JIT_INIT", "JIT_BRANCH"],
                            assemble(args.iga, blobs_asm, "blobs"))
    blobs["JIT_INIT"] = force_first_regdist(blobs["JIT_INIT"], 0, "JIT_INIT")
    blobs["JIT_BRANCH"] = force_first_regdist(blobs["JIT_BRANCH"], 0, "JIT_BRANCH")

    units_asm = build_units_asm()
    unit_labels = ["JIT_UNIT_%d_%d_%d_%d" % (op, dst, src, pred)
                   for op in range(ARITH_OPS) for dst in range(8)
                   for src in range(8 if op <= OP_ADD_RS else 1)
                   for pred in (0, 1)]
    units = split_by_counts(units_asm, unit_labels,
                            assemble(args.iga, units_asm, "units"))
    # Opcodes 0..4 consume MR in their first instruction.  Opcodes 5..8 start
    # with the immediate move and get an internal dependency on it.
    for op in range(ARITH_OPS):
        first = 1 if op < OP_ADD_RS else 0
        for dst in range(8):
            for src in range(8 if op <= OP_ADD_RS else 1):
                for pred in (0, 1):
                    k = "JIT_UNIT_%d_%d_%d_%d" % (op, dst, src, pred)
                    units[k] = force_first_regdist(units[k], first, k)

    for name, data in [("PREFIX", prefix), ("FINALIZE", finalize)] + list(blobs.items()):
        if len(data) % 16:
            raise SystemExit("%s length %d is not a multiple of 16" % (name, len(data)))
    for name, data in units.items():
        if len(data) % 16:
            raise SystemExit("%s length %d is not a multiple of 16" % (name, len(data)))

    # Every immediate-bearing unit (opcodes 5..8) and the branch unit must
    # start with the same patchable vector immediate move.  Its immediate is
    # zero here and is replaced by the runtime (dword 3 of the instruction).
    imm_ref = blobs["JIT_BRANCH"][:16]
    if len(imm_ref) != 16 or imm_ref[12:16] != b"\0\0\0\0":
        raise SystemExit("JIT_BRANCH does not start with a zero-immediate move")
    for op in range(OP_ADD_RS, ARITH_OPS):
        for dst in range(8):
            for src in range(8 if op <= OP_ADD_RS else 1):
                for pred in (0, 1):
                    k = "JIT_UNIT_%d_%d_%d_%d" % (op, dst, src, pred)
                    if units[k][:16] != imm_ref:
                        raise SystemExit("%s does not start with the immediate move" % k)

    blob = bytearray()
    ranges = {}

    def add(name, data):
        ranges[name] = (len(blob), len(data))
        blob.extend(data)

    add("prefix", prefix)
    add("finalize", finalize)
    for name in ["JIT_INIT", "JIT_BRANCH"]:
        add(name, blobs[name])

    main_table = []
    pred_table = []
    for op in range(ARITH_OPS):
        for dst in range(8):
            for src in range(8):
                key_src = src if op <= OP_ADD_RS else 0
                for pred, table in ((0, main_table), (1, pred_table)):
                    k = "JIT_UNIT_%d_%d_%d_%d" % (op, dst, key_src, pred)
                    if k not in ranges:
                        add(k, units[k])
                    table.append(ranges[k])

    lines = []
    lines.append("/* hashx_jit_templates.h - generated gen12lp HashX JIT units." )
    lines.append(" * Generated by tools/gen_i915_hashx_jit.py; do not edit by hand.")
    lines.append(" * Assemble: iga64 -p 12p1 -Xforce-no-compact -Xauto-deps." )
    lines.append(" * Normal builds embed this header and need no IGA. */" )
    lines.append("#ifndef ANUBIS_I915_HASHX_JIT_TEMPLATES_H")
    lines.append("#define ANUBIS_I915_HASHX_JIT_TEMPLATES_H")
    lines.append("")
    lines.append("#include <stdint.h>")
    lines.append("")
    lines.append(c_array("anubis_i915_jit_blob", bytes(blob)))
    lines.append("")
    lines.append("typedef struct { uint32_t off, len; } anubis_i915_jit_blob_range;")
    lines.append("")
    for name in ["prefix", "finalize", "JIT_INIT", "JIT_BRANCH"]:
        off, ln = ranges[name]
        macro = name[4:] if name.startswith("JIT_") else name
        lines.append("#define ANUBIS_I915_JIT_%s_OFF %du" % (macro.upper(), off))
        lines.append("#define ANUBIS_I915_JIT_%s_LEN %du" % (macro.upper(), ln))
    lines.append("#define ANUBIS_I915_JIT_UNIT_COUNT %d" % len(main_table))
    for kind, table in (("main", main_table), ("pred", pred_table)):
        lines.append("static const anubis_i915_jit_blob_range")
        lines.append("anubis_i915_jit_unit_%s[%d] = {" % (kind, len(table)))
        for off, ln in table:
            lines.append("    { %du, %du }," % (off, ln))
        lines.append("};")
    lines.append("#endif /* ANUBIS_I915_HASHX_JIT_TEMPLATES_H */")
    Path(args.out).write_text("\n".join(lines) + "\n")

    print("HashX JIT units: blob=%d bytes, %d entries" %
          (len(blob), len(main_table)))
    print("prefix=%d finalize=%d" % (len(prefix), len(finalize)))


def selftest():
    """Pure-Python structural check; no IGA required."""
    text = build_units_asm()
    for op in range(ARITH_OPS):
        srcs = range(8) if op <= OP_ADD_RS else (0,)
        for dst in range(8):
            for src in srcs:
                for pred in (0, 1):
                    label = "JIT_UNIT_%d_%d_%d_%d:" % (op, dst, src, pred)
                    if label not in text:
                        raise SystemExit("HashX JIT selftest: missing %s" % label)
    if "JIT_BRANCH:" not in build_blobs_asm():
        raise SystemExit("HashX JIT selftest: missing branch unit")
    for marker in ("r64.0<8;8,1>", "r66.0<8;8,1>",
                   "r24.0<1>:ud", "r18.0<1>:ud"):
        if marker not in text:
            raise SystemExit("HashX JIT selftest: missing %s" % marker)
    print("HashX JIT selftest OK: 9 opcodes, 576 units, r64..r95 register map")


if __name__ == "__main__":
    main()
