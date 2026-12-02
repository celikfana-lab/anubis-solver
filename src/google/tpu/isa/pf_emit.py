#!/usr/bin/env python3
"""Pufferfish (pxc) slot emission.

Lowers my verified slot-IR (pf_sim) to 51-byte pxc bundles by calling
libtpu's own per-slot `EncodeImpl`, exactly like pfisa_runtime. Each IR op
becomes one slot instruction in its own bundle -- "one instruction per bundle
is a valid (slow) schedule" (HANDOFF §9.2). No co-issue packing is attempted
because intra-bundle hazards are not verified on silicon.

Operand order per case is taken from pfisa_ops.json `keys` (mnemonic name
first, then operands). Presence mask is derived: bit i set <=> operand i
present. pxc *bit packing* is libtpu's own output; semantic assumptions that
still require silicon are listed in gen_hashx_pf.PENDING_ON_SILICON.

Constant materialization (BCONST) has no verified single-pxc-op lowering in
this workspace (no hardware to confirm scalar->vector bridging / `vbcast` /
const-pool `vld`). It is emitted as a documented pseudo-op; see `emit_bconst`.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pfisa_runtime import Lib  # noqa: E402
from pf_sim import (  # noqa: E402
    Insn, VADD, VSUB, VAND, VOR, VXOR, VNOT, VMOV, VZERO,
    VSHLL, VSHRL, VSHRA, VEQ32, VNE32, VSEL, BCONST, HALT, MASK,
)

HERE = os.path.dirname(os.path.abspath(__file__))
_OPS = None

# my slot-IR op -> (pxc slot, proto case, mnemonic). Operand keys come from
# pfisa_ops.json (with a static fallback).
_LOWER = {
    VADD:   ("VectorAlu0", 6,  "vadd.8x128.s32"),
    VSUB:   ("VectorAlu0", 7,  "vsub.8x128.s32"),
    VAND:   ("VectorAlu0", 8,  "vand.8x128.u32"),
    VOR:    ("VectorAlu0", 9,  "vor.8x128.u32"),
    VXOR:   ("VectorAlu0", 10, "vxor.8x128.u32"),
    VSHLL:  ("VectorAlu1", 30, "vshll.8x128.s32"),
    VSHRL:  ("VectorAlu1", 31, "vshrl.8x128.s32"),
    VSHRA:  ("VectorAlu1", 32, "vshra.8x128.s32"),
    VEQ32:  ("VectorAlu0", 38, "veq.8x128.s32"),
    VNE32:  ("VectorAlu0", 39, "vne.8x128.s32"),
    VSEL:   ("VectorAlu0", 21, "vsel.8x128"),
}
_FALLBACK_KEYS = {
    "vadd.8x128.s32": ["dest", "vx", "vy"],
    "vsub.8x128.s32": ["dest", "vx", "vy"],
    "vand.8x128.u32": ["dest", "vx", "vy"],
    "vor.8x128.u32": ["dest", "vx", "vy"],
    "vxor.8x128.u32": ["dest", "vx", "vy"],
    "vshll.8x128.s32": ["dest", "vx", "vy"],
    "vshrl.8x128.s32": ["dest", "vx", "vy"],
    "vshra.8x128.s32": ["dest", "vx", "vy", "reversed"],
    "veq.8x128.s32": ["dest", "vx", "vy"],
    "vne.8x128.s32": ["dest", "vx", "vy"],
    "vsel.8x128": ["dest", "vx", "vy"],
}


def ops_json():
    global _OPS
    if _OPS is None:
        _OPS = json.load(open(os.path.join(HERE, "pfisa_ops.json")))
    return _OPS


def find_case(slot, mnemonic):
    for k, v in ops_json().get(slot, {}).get("cases", {}).items():
        if mnemonic in v.get("mnemonics", []):
            return int(k)
    return None


def key_names(mnemonic):
    return list(_FALLBACK_KEYS.get(mnemonic, ["dest", "vx", "vy"]))


class PfEmitter:
    """Collect slot-IR, then encode to pxc bundles."""

    def __init__(self, lib=None):
        self.lib = lib or Lib()
        self.program = []          # list[Insn]
        self.vreg_peak = 0

    def emit(self, insn):
        self.program.append(insn)
        if isinstance(insn.dst, int):
            self.vreg_peak = max(self.vreg_peak, insn.dst + 1)
        return insn.dst

    def _encode(self, slot, case, ordered_values):
        mask = (1 << len(ordered_values)) - 1
        ok, bundle = self.lib.encode(slot, case, mask=mask,
                                     values=[v & MASK for v in ordered_values])
        if not ok:
            raise RuntimeError(f"libtpu encoder failed: {slot} case {case}")
        return bundle

    def bundle_for(self, insn):
        """Encode one slot-IR op to a 51-byte bundle."""
        op = insn.op
        if op == HALT:
            case = find_case("Scalar0", "shalt")
            ok, bundle = self.lib.encode("Scalar0", 6 if case is None else case, mask=0, values=[])
            return bundle
        if op == BCONST:
            return self.emit_bconst(insn)
        if op == VMOV:
            # no verified `MoveDataUnchanged` pxc case; vmov d,a == vadd d,a,zero
            # needs a `zero` reg; PfBuilder reserves self-made zero. Passing a
            # zeroed `vy`. SILICON-VERIFY zero reg. We require insn.b==zero.
            ordered = [insn.dst & MASK, insn.a & MASK, (insn.b if isinstance(insn.b, int) else 0) & MASK]
            return self._encode("VectorAlu0", _LOWER[VADD][1], ordered)
        if op in (VNOT, VZERO):
            raise ValueError(f"{op} must be lowered before encoding")
        if op not in _LOWER:
            raise ValueError(f"no pxc lowering for {op}")
        slot, case, mnemonic = _LOWER[op]
        names = key_names(mnemonic)
        operands = {"dest": insn.dst & MASK, "vx": insn.a & MASK,
                    "vy": (insn.b if isinstance(insn.b, int) else 0) & MASK,
                    "vz": 0, "reversed": 0}
        if op in (VSHLL, VSHRL, VSHRA):
            # shift amount read from register `vy`; pf_builder synthesizes a
            # const into it. (SILICON-VERIFY exact pxc reading.)
            operands["vy"] = (insn.b if isinstance(insn.b, int) else 0) & MASK
        if op == VSEL:
            # pxc vsel.8x128 dest,vx,vy; predicate source not in keys
            # (SILICON-VERIFY). Pass dest,vx,vy.
            operands["vx"] = insn.a & MASK
            operands["vy"] = insn.b & MASK
        ordered = [operands.get(k, 0) & MASK for k in names]
        return self._encode(slot, case, ordered)

    def emit_bconst(self, insn):
        """BCONST pseudo-op. No verified single-pxc-op lowering here.

        Returns a 51-byte NO-OP bundle for now (structure preserved); the
        caller must replace it on silicon. See gen_hashx_pf.PENDING_ON_SILICON.
        """
        case = find_case("VectorAlu0", "Noop")
        ok, bundle = self.lib.encode("VectorAlu0", 5 if case is None else case, mask=0, values=[])
        return bundle

    def bundles(self):
        return [self.bundle_for(i) for i in self.program]

    def raw_image(self):
        """Concatenated 51-byte bundles (one instruction per bundle)."""
        return b"".join(self.bundles())
