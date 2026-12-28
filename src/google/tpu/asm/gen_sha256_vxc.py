#!/usr/bin/env python3
"""Emit a complete SHA-256 kernel for the vxc (Viperfish/v5e) TensorCore ISA.

The algorithm is the same fast path the Anubis WASM tier and sha256_pjrt.c use:

  * one 32-bit SHA-256 state per SIMD lane;
  * the challenge is padded once and the four nonce bytes are spliced into
    the one 64-byte block per lane (raw_len + 4 <= 55, the single-block fast
    path in wasm/sha256_pow.c and the only shape sha256_pjrt.c builds);
  * nonce byte order is the Anubis convention: little-endian when the last
    challenge byte has bit 7 set, big-endian otherwise;
  * all 64 rounds and the W[16..63] expansion are fully unrolled.

Unlike asm/sha256_pf.s, every operation here has a real vxc encoding. The
assembler is ../isa/vxcasm.py, which builds a TensorCoreProgram proto and
hands it to libtpu.so's native EncoderVfTensorCore.

Kernel ABI (a raw TensorCore program has no function-call ABI; this is the
register contract we use):

  input   v31   broadcast base nonce (same 32-bit value in every lane)
  input   lane_id instruction supplies each lane's independent index
  output  v0..v7   the eight 32-bit SHA-256 digest words, big-endian on the
                   wire, one digest per lane
  clobbered v8..v30, plus v0..v7 are replaced by the digest

The challenge bytes are baked into this program as immediate constants; pass
a different --challenge to generate another kernel. That is deliberate: the
prototype is a single-block compression kernel, with host/memory load-store
scaffolding intentionally outside it. The digest output can be compared or
stored by the caller.

Syntax is the canonical proto-opcode dialect accepted by vxcasm.py. The
generator also bundles independent ALU ops into each 64-byte VLIW bundle,
using the shared immediate sideband (three 32-bit constants per bundle).

    python3 gen_sha256_vxc.py
    python3 gen_sha256_vxc.py --challenge HEX --out sha256_vxc.s --bin sha256_vxc.bin
    python3 gen_sha256_vxc.py --emulate
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ISA_DIR = os.path.normpath(os.path.join(HERE, "..", "isa"))
sys.path.insert(0, ISA_DIR)

DEFAULT_CHALLENGE = (
    "9f3c1a7b24d5e8061c2b3a495867f0e1"
    "d2c3b4a5968778695a4b3c2d1e0f1a2b"
)

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

# Register map. Staying inside the conservative 32-vreg file also keeps the
# listing compatible with the 32-register model in the older v5e handoff.
STATE = list(range(0, 8))       # physical regs for logical a b c d e f g h
W = list(range(8, 24))          # W[i & 15] lives in W[i & 15]
T0, T1, T2, T3, T4, T5, T6, T7 = range(24, 32)
LANE_ID = T6                    # v30, scratch after nonce generation
NONCE = T5                      # v29, scratch after nonce generation
BASE_NONCE = 31                 # v31, input argument (kept until nonce ready)

IMM_PAIRS = [
    ("VECTOR_Y_IMM1_IMM0", 0, 1),
    ("VECTOR_Y_IMM3_IMM2", 2, 3),
    ("VECTOR_Y_IMM5_IMM4", 4, 5),
]


@dataclass
class Op:
    opcode: str
    fields: Dict[str, object] = field(default_factory=dict)
    imm: Optional[int] = None
    reads: Set[int] = field(default_factory=set)
    writes: Set[int] = field(default_factory=set)


def reg_fields(reg: int) -> Dict[str, object]:
    return {"dest": reg}


def add_op(ops: List[Op], opcode: str, dest: int, src: int,
           y_src: str = "VECTOR_Y_VREG", y_vreg: Optional[int] = None,
           const: Optional[int] = None) -> None:
    fields: Dict[str, object] = {"dest": dest, "x": src}
    reads: Set[int] = {src}
    if const is not None:
        assert 0 <= const <= 0xFFFFFFFF
        # Scheduler replaces the placeholder selector with one of the three
        # immediate pairs in the bundle.
        fields["y_src"] = "IMM"
        fields["_const"] = const
        imm = const
    else:
        assert y_vreg is not None
        fields["y_src"] = y_src
        fields["y_vreg"] = y_vreg
        reads.add(y_vreg)
        imm = None
    ops.append(Op(opcode, fields, imm=imm, reads=reads, writes={dest}))


def move_const(ops: List[Op], dest: int, value: int) -> None:
    value &= 0xFFFFFFFF
    ops.append(Op("vector_move", {"dest": dest, "y_src": "IMM", "_const": value},
                  imm=value, reads=set(), writes={dest}))


def xor_reg(ops: List[Op], dest: int, x: int, y: int) -> None:
    add_op(ops, "vector_bitwise_xor", dest, x, y_vreg=y)


def and_reg(ops: List[Op], dest: int, x: int, y: int) -> None:
    add_op(ops, "vector_bitwise_and", dest, x, y_vreg=y)


def or_reg(ops: List[Op], dest: int, x: int, y: int) -> None:
    add_op(ops, "vector_bitwise_or", dest, x, y_vreg=y)


def add_reg(ops: List[Op], dest: int, x: int, y: int) -> None:
    add_op(ops, "vector_integer_add", dest, x, y_vreg=y)


def add_const(ops: List[Op], dest: int, x: int, value: int) -> None:
    add_op(ops, "vector_integer_add", dest, x, const=value)


def and_const(ops: List[Op], dest: int, x: int, value: int) -> None:
    add_op(ops, "vector_bitwise_and", dest, x, const=value)


def shr_const(ops: List[Op], dest: int, x: int, amount: int) -> None:
    if amount == 0:
        # A move is still needed when dest != x; in this generator all zero
        # shifts are avoided by the caller, so keep this explicit.
        ops.append(Op("vector_move", {"dest": dest, "y_src": "VECTOR_Y_VREG",
                                      "y_vreg": x},
                      reads={x}, writes={dest}))
    else:
        add_op(ops, "vector_logical_shift_right", dest, x, const=amount)


def shl_const(ops: List[Op], dest: int, x: int, amount: int) -> None:
    if amount == 0:
        ops.append(Op("vector_move", {"dest": dest, "y_src": "VECTOR_Y_VREG",
                                      "y_vreg": x},
                      reads={x}, writes={dest}))
    else:
        add_op(ops, "vector_logical_shift_left", dest, x, const=amount)


def emit_rotr(ops: List[Op], dest: int, src: int, n: int, tmp: int) -> None:
    """dest = rotr32(src, n), using logical shifts and an OR."""
    lo = 32 - n
    shr_const(ops, tmp, src, n)
    shl_const(ops, dest, src, lo)
    or_reg(ops, dest, tmp, dest)


def emit_big_sigma(ops: List[Op], dest: int, src: int,
                   r1: int, r2: int, r3: int, tmp1: int, tmp2: int) -> None:
    """dest = rotr(src,r1) ^ rotr(src,r2) ^ rotr(src,r3)."""
    emit_rotr(ops, dest, src, r1, tmp1)
    emit_rotr(ops, tmp2, src, r2, tmp1)
    xor_reg(ops, dest, dest, tmp2)
    emit_rotr(ops, tmp2, src, r3, tmp1)
    xor_reg(ops, dest, dest, tmp2)


def emit_small_sigma(ops: List[Op], dest: int, src: int,
                     r1: int, r2: int, shr: int,
                     tmp1: int, tmp2: int) -> None:
    """dest = rotr(src,r1) ^ rotr(src,r2) ^ (src >> shr)."""
    emit_rotr(ops, dest, src, r1, tmp1)
    emit_rotr(ops, tmp2, src, r2, tmp1)
    xor_reg(ops, dest, dest, tmp2)
    shr_const(ops, tmp1, src, shr)
    xor_reg(ops, dest, dest, tmp1)


def prepare_block(raw: bytes, use_le: bool) -> Tuple[List[int], List[Tuple[int, int, int]]]:
    """Return the 16 big-endian block words and the nonce splice plan.

    Each splice entry is (word index, shift-left amount, shift-right amount),
    matching sha256_pjrt.c: the nonce integer is byte-extracted into the
    zeroed four-byte nonce window of the padded block.
    """
    n = len(raw)
    if n < 1 or n + 4 > 55:
        raise ValueError("challenge must be 1..51 bytes for the single-block kernel")
    block = bytearray(64)
    block[:n] = raw
    # nonce window [n, n+4) is zero in the template
    block[n + 4] = 0x80
    bits = (n + 4) * 8
    block[56:64] = bits.to_bytes(8, "big")
    words = [int.from_bytes(block[4 * j:4 * j + 4], "big") for j in range(16)]
    plan: List[Tuple[int, int, int]] = []
    for i in range(4):
        byte = n + i
        word = byte >> 2
        shift = 8 * (3 - (byte & 3))
        nshift = 8 * i if use_le else 8 * (3 - i)
        plan.append((word, shift, nshift))
    return words, plan


def build_ops(raw: bytes) -> Tuple[List[Op], bool, List[Tuple[int, int, int]]]:
    use_le = raw[-1] >= 0x80
    words, plan = prepare_block(raw, use_le)
    ops: List[Op] = []

    # 1. Working state and the 16 prepared block words.
    for i, value in enumerate(IV):
        move_const(ops, STATE[i], value)
    for j, value in enumerate(words):
        move_const(ops, W[j], value)

    # 2. Per-lane nonce = lane_id + base_nonce, then splice its four bytes.
    ops.append(Op("lane_id", {"dest": LANE_ID}, reads=set(), writes={LANE_ID}))
    add_reg(ops, NONCE, LANE_ID, BASE_NONCE)
    for word, shift, nshift in plan:
        wreg = W[word]
        # Keep the intermediate in T2 (v26) so all four splices can reuse it.
        if nshift:
            shr_const(ops, T2, NONCE, nshift)
            masked_src = T2
        else:
            masked_src = NONCE
        and_const(ops, T2, masked_src, 0xFF)
        if shift:
            shl_const(ops, T2, T2, shift)
        add_reg(ops, wreg, wreg, T2)

    # 3. Message schedule W[16..63] and the 64 compression rounds.
    state = list(STATE)
    for i in range(64):
        if i >= 16:
            w_old = W[i & 15]
            w15 = W[(i - 15) & 15]
            w2 = W[(i - 2) & 15]
            w7 = W[(i - 7) & 15]
            # s0 into T0, s1 into T3
            emit_small_sigma(ops, T0, w15, 7, 18, 3, T1, T2)
            emit_small_sigma(ops, T3, w2, 17, 19, 10, T4, T5)
            add_reg(ops, T6, T0, w7)
            add_reg(ops, T6, T6, T3)
            add_reg(ops, w_old, w_old, T6)

        pa, pb, pc, pd, pe, pf, pg, ph = state
        w_i = W[i & 15]

        # S1(e) -> T0
        emit_big_sigma(ops, T0, pe, 6, 11, 25, T1, T2)
        # Ch(e,f,g) = g ^ (e & (f ^ g)) -> T2
        xor_reg(ops, T2, pf, pg)
        and_reg(ops, T2, pe, T2)
        xor_reg(ops, T2, pg, T2)
        # T1 = h + S1(e) + Ch + K[i] + W[i] -> T3
        add_reg(ops, T3, ph, T0)
        add_reg(ops, T3, T3, T2)
        add_reg(ops, T3, T3, w_i)
        add_const(ops, T3, T3, K[i])
        # S0(a) -> T4
        emit_big_sigma(ops, T4, pa, 2, 13, 22, T5, T6)
        # Maj(a,b,c) = (a & b) ^ (c & (a ^ b)) -> T5
        xor_reg(ops, T5, pa, pb)
        and_reg(ops, T5, pc, T5)
        and_reg(ops, T6, pa, pb)
        xor_reg(ops, T5, T5, T6)
        # T2 = S0(a) + Maj -> T4
        add_reg(ops, T4, T4, T5)
        # new e = d + T1 (write into old d register)
        add_reg(ops, pd, pd, T3)
        # new a = T1 + T2 (write into old h register)
        add_reg(ops, ph, T3, T4)
        # Cyclic rename: new (a,b,c,d,e,f,g,h) = (old h, old a..old g)
        state = [ph, pa, pb, pc, pd, pe, pf, pg]

    # 64 is a multiple of 8, so the rotating physical mapping returns to v0..v7.
    assert state == STATE
    # 4. Feed-forward with the IV. A single-block digest is working + IV.
    for i, value in enumerate(IV):
        add_const(ops, STATE[i], STATE[i], value)

    return ops, use_le, plan


def schedule(ops: Sequence[Op], latency_aware: bool = False) -> List[Dict[str, object]]:
    """Greedy VLIW bundling with RAW/WAR/WAW dependencies and shared imms.

    With ``latency_aware`` the dependency gap is widened to the encoded
    instruction latency (2 for vector ALU, 1 for vector_move).  The default
    keeps the original one-bundle-gap schedule.
    """
    deps: List[Set[int]] = []
    last_writer: Dict[int, int] = {}
    readers_since_write: Dict[int, List[int]] = {}

    for i, op in enumerate(ops):
        d: Set[int] = set()
        # RAW: current read sees the most recent writer.
        for r in op.reads:
            if r in last_writer:
                d.add(last_writer[r])
        # WAW and WAR: wait for the previous writer and every reader since it.
        for w in op.writes:
            if w in last_writer:
                d.add(last_writer[w])
            for r in readers_since_write.get(w, []):
                if r != i:
                    d.add(r)
            last_writer[w] = i
            readers_since_write[w] = []
        # Register current reads that are not overwritten by this same op.
        for r in op.reads:
            if r not in op.writes:
                readers_since_write.setdefault(r, []).append(i)
        deps.append(d)

    bundles: List[Dict[str, object]] = []
    assigned: Dict[int, int] = {}

    for i, op in enumerate(ops):
        if latency_aware:
            offsets = []
            for p in deps[i]:
                # vector_move has latency 1; all other emitted vector ALU ops 2.
                lat = 1 if ops[p].opcode == "vector_move" else 2
                offsets.append(assigned[p] + lat)
            earliest = max(offsets, default=0)
        else:
            earliest = max((assigned[p] + 1 for p in deps[i]), default=0)
        b = earliest
        while True:
            while b >= len(bundles):
                bundles.append({"ops": [], "imm_pairs": 0})
            bundle = bundles[b]
            n_imm = 1 if op.imm is not None else 0
            if len(bundle["ops"]) < 4 and bundle["imm_pairs"] + n_imm <= 3:
                bundle["ops"].append(i)
                bundle["imm_pairs"] += n_imm
                assigned[i] = b
                break
            b += 1
    return bundles


def render(raw: bytes, challenge_hex: str, latency_aware: bool = False) -> Tuple[str, bytes, bool, List[Tuple[int, int, int]]]:
    ops, use_le, plan = build_ops(raw)
    bundles = schedule(ops, latency_aware=latency_aware)

    lines: List[str] = []
    lines.append("# sha256_vxc.s -- complete SHA-256 for the vxc / Viperfish TensorCore ISA.")
    lines.append("# Generated by gen_sha256_vxc.py -- do not edit by hand.")
    lines.append("# Assembler: ../isa/vxcasm.py (libtpu EncoderVfTensorCore, 64-byte bundles).")
    lines.append("#")
    lines.append("# Workload: one single-block SHA-256 per lane, matching the fast path in")
    lines.append("# wasm/sha256_pow.c and the prepared template in sha256_pjrt.c.")
    lines.append(f"# challenge: {challenge_hex} ({len(raw)} bytes)")
    lines.append(f"# nonce byte order: {'little-endian' if use_le else 'big-endian'}")
    lines.append("#")
    lines.append("# Register contract:")
    lines.append("#   input   v31       broadcast base nonce (per-lane nonce = lane_id + v31)")
    lines.append("#   output  v0..v7    digest words h0..h7 (big-endian bytes on the wire)")
    lines.append("#   clobber v8..v30   message schedule and temporaries")
    lines.append("#")
    lines.append("# Kernel structure:")
    lines.append("#   1. load IV and the padded 16-word block template (nonce bytes zero)")
    lines.append("#   2. splices each lane's 32-bit nonce into the four byte positions")
    lines.append("#      using the Anubis byte order (last challenge byte >= 0x80 => LE)")
    lines.append("#   3. expands W[16..63] and runs all 64 SHA-256 rounds straight-line")
    lines.append("#   4. adds the IV into the working state; the digest remains in v0..v7")
    lines.append("#")
    lines.append("# vxc has no bit-rotate opcode: every rotr(x,n) is two logical shifts plus")
    lines.append("# an OR. 32-bit constants and shift amounts are supplied through the")
    lines.append("# bundle immediate sideband (IMM1_IMM0 / IMM3_IMM2 / IMM5_IMM4).")
    lines.append("")
    lines.append(f"# {len(ops)} vector-ALU operations packed into {len(bundles)} 64-byte bundles")
    lines.append("")

    for b_idx, bundle in enumerate(bundles):
        parts: List[str] = []
        imm_fields: List[Tuple[int, int]] = []
        pair_no = 0
        for slot_idx, op_idx in enumerate(bundle["ops"]):
            op = ops[op_idx]
            fields = dict(op.fields)
            const_val = fields.pop("_const", None)
            if const_val is not None:
                assert pair_no < 3
                sel, lo_f, hi_f = IMM_PAIRS[pair_no]
                pair_no += 1
                fields["y_src"] = sel
                imm_fields.append((lo_f, const_val & 0xFFFF))
                imm_fields.append((hi_f, (const_val >> 16) & 0xFFFF))
            slot = f"va{slot_idx}"
            ftext = " ".join(f"{k}={v}" for k, v in fields.items())
            parts.append(f"{slot}.{op.opcode} {ftext}".rstrip())
        if imm_fields:
            itext = " ".join(f"imm_{idx}=0x{val:04x}" for idx, val in imm_fields)
            parts.append(f"imm {itext}")
        line = "; ".join(parts)
        lines.append(line)
    lines.append("")
    text = "\n".join(lines)
    return text, raw, use_le, plan


# ---------------------------------------------------------------------------
# Small executable model of the generated subset, used by --emulate/tests.
# ---------------------------------------------------------------------------

def _parse_number(tok: str) -> int:
    s = tok.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    if s.startswith("0b") or s.startswith("0B"):
        return int(s, 2)
    return int(s, 10)


def _imm_pair_index(y_src: str) -> Optional[int]:
    return {
        "VECTOR_Y_IMM1_IMM0": 0,
        "IMM1_IMM0": 0,
        "VECTOR_Y_IMM3_IMM2": 1,
        "IMM3_IMM2": 1,
        "VECTOR_Y_IMM5_IMM4": 2,
        "IMM5_IMM4": 2,
    }.get(y_src)


def emulate(asm_text: str, raw: bytes, base_nonce: int, lanes: int = 8) -> List[bytes]:
    """Execute the assembly subset emitted by this generator.

    This is deliberately independent of the dataclass Op list: it reads the
    emitted text, so tests cover the actual listing (sideband selectors,
    immediate placement, register names, and bundle contents).
    """
    if lanes < 1:
        raise ValueError("lanes must be positive")
    regs: List[List[int]] = [[0] * lanes for _ in range(128)]
    regs[BASE_NONCE] = [base_nonce & 0xFFFFFFFF] * lanes
    MASK = 0xFFFFFFFF

    def get_y(fields: Dict[str, int], imm: Dict[int, int]) -> List[int]:
        ysrc = fields.get("y_src")
        if ysrc is None:
            # shorthand y=<integer> means VREG
            y = fields["y"]
            return regs[y]
        if ysrc == 0 or ysrc == "VECTOR_Y_VREG" or ysrc == "VREG":
            return regs[fields["y_vreg"]]
        p = _imm_pair_index(str(ysrc))
        if p is not None:
            val = (imm.get(2 * p, 0) & 0xFFFF) | ((imm.get(2 * p + 1, 0) & 0xFFFF) << 16)
            return [val] * lanes
        # symbolic constants used by tests / future edits
        if str(ysrc).endswith("ZERO"):
            return [0] * lanes
        if str(ysrc).endswith("INT_ONE"):
            return [1] * lanes
        if str(ysrc).endswith("INT_NEGATIVE_ONE"):
            return [MASK] * lanes
        raise ValueError(f"unsupported y_src {ysrc!r}")

    for lineno, raw_line in enumerate(asm_text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        segments = [s.strip() for s in line.split(";") if s.strip()]
        imm: Dict[int, int] = {}
        op_segments: List[str] = []
        for seg in segments:
            if seg.startswith("imm ") or seg.startswith("immediates "):
                for tok in seg.split()[1:]:
                    k, v = tok.split("=", 1)
                    if k.startswith("imm_"):
                        imm[int(k[4:])] = _parse_number(v)
            else:
                op_segments.append(seg)
        for seg in op_segments:
            toks = seg.split()
            head = toks[0]
            if "." not in head:
                raise ValueError(f"line {lineno}: expected slot.opcode, got {head!r}")
            _, opname = head.split(".", 1)
            fields: Dict[str, object] = {}
            for tok in toks[1:]:
                k, v = tok.split("=", 1)
                if k == "y_src":
                    fields[k] = v
                else:
                    fields[k] = _parse_number(v)

            if opname == "lane_id":
                regs[fields["dest"]] = list(range(lanes))
                continue
            if opname == "vector_move":
                ysrc = fields.get("y_src")
                if ysrc in (0, "0", "VECTOR_Y_VREG", "VREG"):
                    val = regs[fields["y_vreg"]]
                else:
                    val = get_y(fields, imm)
                regs[fields["dest"]] = list(val)
                continue

            x = regs[fields["x"]]
            y = get_y(fields, imm)
            dest = fields["dest"]
            if opname == "vector_integer_add":
                out = [(a + b) & MASK for a, b in zip(x, y)]
            elif opname == "vector_bitwise_xor":
                out = [(a ^ b) & MASK for a, b in zip(x, y)]
            elif opname == "vector_bitwise_and":
                out = [(a & b) & MASK for a, b in zip(x, y)]
            elif opname == "vector_bitwise_or":
                out = [(a | b) & MASK for a, b in zip(x, y)]
            elif opname == "vector_logical_shift_left":
                out = [(a << (b & 31)) & MASK for a, b in zip(x, y)]
            elif opname == "vector_logical_shift_right":
                out = [(a & MASK) >> (b & 31) for a, b in zip(x, y)]
            else:
                raise ValueError(f"line {lineno}: unsupported opcode {opname!r}")
            regs[dest] = out

    digests = []
    for lane in range(lanes):
        d = bytearray()
        for w in range(8):
            d.extend(regs[w][lane].to_bytes(4, "big"))
        digests.append(bytes(d))
    return digests


def expected_digest(raw: bytes, nonce: int, use_le: bool) -> bytes:
    nb = (nonce & 0xFFFFFFFF).to_bytes(4, "little" if use_le else "big")
    return hashlib.sha256(raw + nb).digest()


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--challenge", default=DEFAULT_CHALLENGE,
                    help="hex challenge bytes (default: sha256_pjrt.c default)")
    ap.add_argument("--out", default=os.path.join(HERE, "sha256_vxc.s"),
                    help="output assembly listing")
    ap.add_argument("--bin", dest="bin_path", default=None,
                    help="also assemble this listing to a binary")
    ap.add_argument("--check", action="store_true",
                    help="verify --out is up to date instead of writing it")
    ap.add_argument("--emulate", action="store_true",
                    help="run the generated listing on a software model and compare hashlib")
    ap.add_argument("--latency-aware", action="store_true",
                    help="widen dependency gaps to encoded instruction latency (experimental)")
    ap.add_argument("--lanes", type=int, default=8, help="lanes for --emulate")
    ap.add_argument("--base-nonce", type=lambda s: int(s, 0), default=0,
                    help="base nonce for --emulate (hex/decimal)")
    args = ap.parse_args(argv)

    raw = bytes.fromhex(args.challenge)
    try:
        text, raw, use_le, _plan = render(raw, args.challenge, latency_aware=args.latency_aware)
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")

    if args.check:
        cur = open(args.out).read() if os.path.exists(args.out) else ""
        if cur != text:
            raise SystemExit(f"{args.out} is stale; rerun {os.path.basename(__file__)}")
        print(f"{args.out}: up to date")
    else:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"wrote {args.out}: {len(raw)}-byte challenge, "
              f"{len(text.splitlines())} lines")

    if args.bin_path:
        from vxcasm import VxcRuntime
        rt = VxcRuntime()
        image = rt.assemble(text)
        with open(args.bin_path, "wb") as f:
            f.write(image)
        print(f"wrote {args.bin_path}: {len(image)} bytes / {len(image) // 64} bundles")

    if args.emulate:
        digs = emulate(text, raw, args.base_nonce, args.lanes)
        bad = 0
        for lane, got in enumerate(digs):
            nonce = (args.base_nonce + lane) & 0xFFFFFFFF
            want = expected_digest(raw, nonce, use_le)
            if got != want:
                bad += 1
                print(f"lane {lane} nonce {nonce:#010x}: MISMATCH")
                print(f"  got  {got.hex()}")
                print(f"  want {want.hex()}")
        if bad:
            raise SystemExit(f"{bad}/{args.lanes} lanes mismatched")
        print(f"emulate OK: {args.lanes} lanes, base nonce {args.base_nonce:#x}, "
              f"{'LE' if use_le else 'BE'} nonce, digest "
              f"{digs[0].hex()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
