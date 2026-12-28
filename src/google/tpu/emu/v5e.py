#!/usr/bin/env python3
"""Instruction-level TPU v5e (Viperfish) emulator for VXC and VFC bundles.

The emulator consumes the *real* protobuf programs produced by the native
libtpu decoders (``vxc_codec.decode_body`` and ``vfcasm.VfcRuntime``).  It does
not re-implement or guess the wire bit layout: wire bytes -> native DecodeProgram
-> protobuf bundle -> execution.

Implemented model
-----------------
* VXC TensorCore bundles (64 bytes) and VFC SparseCore SCS/TAC/TEC bundles.
* 32 scalar registers, 16 predicate registers, 16 vector-mask registers,
  128 vector registers, configurable lanes (default 8), six immediates and
  four vector-scalar sideband values per bundle.
* All scalar ALU / scalar-misc ALU, vector ALU, vector load/store, vector
  result, sync, mask and simple/strided DMA instructions.
* VLIW bundle semantics: all slots in one bundle read the pre-bundle state and
  write post-bundle state, so intra-bundle RAW hazards do not leak through.
* A sparse byte-addressable memory used by scalar loads/stores, vector
  loads/stores, atomics and DMA.

Deliberately explicit gaps
--------------------------
* Branch/call targets are not present in the recovered protobuf op messages,
  so branch/call/task-transfer opcodes raise :class:`UnsupportedInstruction`.
* MXU/XLU matrix and transpose dataflow (VXC VectorExtended) and the complex
  SparseCore scan/sort/reduction unit (VFC TecVectorExtended) raise
  :class:`UnsupportedInstruction` unless they are the explicit ``noop``.
* Stream descriptors are recorded as asynchronous stream events but are not
  executed as a separate hardware stream engine.
* Element types are not carried in the VXC/VFC ALU protos; the emulator uses a
  32-bit lane model.  Conversions and packed-bitfield operations implement the
  documented scalar/vector result kinds directly in Python.

CLI
---
    python3 v5e.py --selftest
    python3 v5e.py --isa vxc --run sha256_vxc.s --lanes 8 --base-nonce 0 \
        --sha256 --challenge HEX
    python3 v5e.py --isa vfc --program tec --run prog.s --trace
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import random
import re
import struct
import sys
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
TPU_DIR = os.path.normpath(os.path.join(HERE, ".."))
ISA_DIR = os.path.join(TPU_DIR, "isa")
ASM_DIR = os.path.join(TPU_DIR, "asm")
for _p in (ISA_DIR, ASM_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MASK32 = 0xFFFFFFFF
F32_ONE = 0x3F800000
F32_NEG_ONE = 0xBF800000
F32_HALF = 0x3F000000


class V5EError(Exception):
    """Base emulator error."""


class V5EExecutionError(V5EError):
    """Program execution failed (stall, bad state, alignment, etc.)."""


class UnsupportedInstruction(V5EError):
    """The decoded instruction is valid but outside the modelled execution units."""

    def __init__(self, isa: str, slot_kind: str, opname: str, detail: str = ""):
        self.isa = isa
        self.slot_kind = slot_kind
        self.opname = opname
        self.detail = detail
        msg = "%s %s.%s is not executable: %s" % (isa, slot_kind, opname,
                                                   detail or "unsupported unit")
        super().__init__(msg)


def u32(x: int) -> int:
    return int(x) & MASK32


def s32(x: int) -> int:
    x = int(x) & MASK32
    return x - 0x100000000 if x & 0x80000000 else x


def _fbits(x: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u32(x)))[0]


def _f32(x: float) -> float:
    """Round a Python float through IEEE-754 binary32."""
    try:
        return struct.unpack("<f", struct.pack("<f", float(x)))[0]
    except OverflowError:
        return math.copysign(float("inf"), x)


def _bitsf(x: float) -> int:
    try:
        return struct.unpack("<I", struct.pack("<f", float(x)))[0]
    except OverflowError:
        return 0x7F800000 if x > 0 else 0xFF800000


def _clz32(x: int) -> int:
    x = u32(x)
    return 32 if x == 0 else 32 - x.bit_length()


def _sra32(x: int, n: int) -> int:
    return u32(s32(x) >> (int(n) & 31))


def _float_to_int32(x: float) -> int:
    if math.isnan(x) or math.isinf(x):
        return 0
    v = int(x)  # Python truncates toward zero, like CVTTPS2DQ.
    if v > 0x7FFFFFFF:
        return 0x7FFFFFFF
    if v < -0x80000000:
        return 0x80000000
    return v & MASK32


def _signed_compare(op: str, a: int, b: int) -> bool:
    sa, sb = s32(a), s32(b)
    return {
        "eq": sa == sb, "neq": sa != sb,
        "gt": sa > sb, "gte": sa >= sb, "lt": sa < sb, "lte": sa <= sb,
    }[op]


def _unsigned_compare(op: str, a: int, b: int) -> bool:
    ua, ub = u32(a), u32(b)
    return {
        "eq": ua == ub, "neq": ua != ub,
        "gt": ua > ub, "gte": ua >= ub, "lt": ua < ub, "lte": ua <= ub,
    }[op]


def _float_compare(op: str, a: int, b: int) -> bool:
    fa, fb = _fbits(a), _fbits(b)
    return {
        "eq": fa == fb, "neq": fa != fb,
        "gt": fa > fb, "gte": fa >= fb, "lt": fa < fb, "lte": fa <= fb,
    }[op]


def _float_total_key(bits: int) -> int:
    bits = u32(bits)
    return (bits ^ 0xFFFFFFFF) if bits & 0x80000000 else (bits | 0x80000000)


class SparseMemory:
    """Sparse, byte-addressable memory (4 KiB pages, little-endian helpers)."""

    PAGE = 4096

    def __init__(self):
        self._pages: Dict[int, bytearray] = {}

    def clear(self) -> None:
        self._pages.clear()

    def _page(self, page: int, create: bool = False) -> Optional[bytearray]:
        p = self._pages.get(page)
        if p is None and create:
            p = bytearray(self.PAGE)
            self._pages[page] = p
        return p

    def read_bytes(self, addr: int, length: int) -> bytes:
        addr = u32(addr)
        length = int(length)
        if length <= 0:
            return b""
        out = bytearray()
        while length:
            page = addr // self.PAGE
            off = addr % self.PAGE
            take = min(length, self.PAGE - off)
            p = self._page(page)
            if p is None:
                out.extend(b"\0" * take)
            else:
                out.extend(p[off:off + take])
            addr += take
            length -= take
        return bytes(out)

    def write_bytes(self, addr: int, data: bytes) -> None:
        addr = u32(addr)
        data = bytes(data)
        pos = 0
        while pos < len(data):
            page = addr // self.PAGE
            off = addr % self.PAGE
            take = min(len(data) - pos, self.PAGE - off)
            p = self._page(page, create=True)
            p[off:off + take] = data[pos:pos + take]
            addr += take
            pos += take

    def read_u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read_bytes(addr, 4))[0]

    def write_u32(self, addr: int, value: int) -> None:
        self.write_bytes(addr, struct.pack("<I", u32(value)))

    def read_u16(self, addr: int) -> int:
        return struct.unpack("<H", self.read_bytes(addr, 2))[0]

    def write_u16(self, addr: int, value: int) -> None:
        self.write_bytes(addr, struct.pack("<H", u32(value) & 0xFFFF))

    def read_u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read_bytes(addr, 8))[0]

    def write_u64(self, addr: int, value: int) -> None:
        self.write_bytes(addr, struct.pack("<Q", int(value) & 0xFFFFFFFFFFFFFFFF))


class V5EEmulator:
    """Software model of one TPU v5e TensorCore + SparseCore(S) core."""

    def __init__(self, lanes: int = 8, *, vreg_count: int = 128,
                 sreg_count: int = 32, memory: Optional[SparseMemory] = None,
                 seed: int = 0, trace: bool = False, strict: bool = True,
                 skip_unsupported: bool = False):
        if lanes <= 0 or lanes > 128:
            raise ValueError("lanes must be in 1..128")
        self.lanes = int(lanes)
        self.vreg_count = int(vreg_count)
        self.sreg_count = int(sreg_count)
        self.memory = memory if memory is not None else SparseMemory()
        self.seed = int(seed)
        self.trace_enabled = bool(trace)
        self.strict = bool(strict)
        self.skip_unsupported = bool(skip_unsupported)
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self, clear_memory: bool = False) -> None:
        if clear_memory:
            self.memory.clear()
        self.vreg: List[List[int]] = [[0] * self.lanes for _ in range(self.vreg_count)]
        self.sreg: List[int] = [0] * self.sreg_count
        self.preg: List[bool] = [False] * 16
        self.vmsk: List[int] = [(1 << self.lanes) - 1] * 16
        self.immediates: List[int] = [0] * 6
        self.vscalar: List[int] = [0] * 4
        self.iar: List[List[int]] = [[0] * self.lanes for _ in range(2)]
        self.cbreg: Dict[int, int] = {}
        self.dreg: Dict[int, int] = {}
        self.special: Dict[str, int] = {
            "lcc": 0, "gtc": 0, "yield_request": 0, "tag": 0,
            "tracemark": 0, "sparse_core_id": 0, "tileid": 0,
            "task_bitmap": 0, "fence_status": 0, "dif_depth": 0,
            "dma_credit": 0, "prefetch_depth": 0, "indirect_filter": 0,
            "dma_throttle": 0,
        }
        # flag -> [value, done, public]
        self.sync_flags: Dict[int, List[Any]] = {}
        self.fifos: Dict[str, Deque[Any]] = defaultdict(deque)
        self.rng = random.Random(self.seed)
        self.prng_seed = self.seed
        self.halted = False
        self.cycles = 0
        self.instructions_executed = 0
        self.bundles_executed = 0
        self.fences: List[Tuple[int, str]] = []
        self.trace_events: List[Dict[str, Any]] = []
        self.stream_events: List[Dict[str, Any]] = []
        self.dma_ops: List[Dict[str, Any]] = []
        self.unsupported_ops: List[Tuple[str, str, str]] = []
        self.coverage: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self.last_sync_read: Any = None
        self._in_bundle = False
        self._snap_vreg: Optional[List[List[int]]] = None
        self._snap_sreg: Optional[List[int]] = None
        self._snap_preg: Optional[List[bool]] = None
        self._snap_vmsk: Optional[List[int]] = None

    # -------------------------------------------------------------- snapshots
    def _begin_bundle(self, bundle: Any) -> None:
        self.immediates = [0] * 6
        self.vscalar = [0] * 4
        for field, target in (("immediates", "imm"), ("vector_scalar", "vs")):
            try:
                if bundle.HasField(field):
                    msg = getattr(bundle, field)
                    if target == "imm":
                        self.immediates = [u32(getattr(msg, "imm_%d" % i, 0))
                                           for i in range(6)]
                    else:
                        self.vscalar = [u32(getattr(msg, "vs%d" % i, 0))
                                        for i in range(4)]
            except Exception:
                pass
        self._snap_vreg = [row[:] for row in self.vreg]
        self._snap_sreg = list(self.sreg)
        self._snap_preg = list(self.preg)
        self._snap_vmsk = list(self.vmsk)
        self._in_bundle = True

    def _end_bundle(self) -> None:
        self._in_bundle = False
        self._snap_vreg = None
        self._snap_sreg = None
        self._snap_preg = None
        self._snap_vmsk = None

    def _vread(self, reg: int) -> List[int]:
        reg = int(reg)
        if not 0 <= reg < self.vreg_count:
            raise V5EExecutionError("vector register out of range: v%d" % reg)
        src = self._snap_vreg if self._in_bundle and self._snap_vreg is not None else self.vreg
        return src[reg]

    def _vwrite(self, reg: int, values: Sequence[int]) -> None:
        reg = int(reg)
        if not 0 <= reg < self.vreg_count:
            raise V5EExecutionError("vector register out of range: v%d" % reg)
        vals = [u32(x) for x in values]
        if len(vals) != self.lanes:
            if len(vals) == 1:
                vals = vals * self.lanes
            else:
                raise V5EExecutionError("vector write length %d != lanes %d" %
                                        (len(vals), self.lanes))
        self.vreg[reg] = vals

    def _sread(self, reg: int) -> int:
        reg = int(reg)
        if not 0 <= reg < self.sreg_count:
            raise V5EExecutionError("scalar register out of range: s%d" % reg)
        src = self._snap_sreg if self._in_bundle and self._snap_sreg is not None else self.sreg
        return src[reg]

    def _swrite(self, reg: int, value: int) -> None:
        reg = int(reg)
        if not 0 <= reg < self.sreg_count:
            raise V5EExecutionError("scalar register out of range: s%d" % reg)
        self.sreg[reg] = u32(value)

    def _pread(self, reg: int) -> bool:
        reg = int(reg)
        if not 0 <= reg < len(self.preg):
            raise V5EExecutionError("predicate register out of range: p%d" % reg)
        src = self._snap_preg if self._in_bundle and self._snap_preg is not None else self.preg
        return bool(src[reg])

    def _pwrite(self, reg: int, value: bool) -> None:
        reg = int(reg)
        if not 0 <= reg < len(self.preg):
            raise V5EExecutionError("predicate register out of range: p%d" % reg)
        self.preg[reg] = bool(value)

    def _vmread(self, reg: int) -> int:
        reg = int(reg) & 15
        src = self._snap_vmsk if self._in_bundle and self._snap_vmsk is not None else self.vmsk
        return int(src[reg])

    def _vmwrite(self, reg: int, value: int) -> None:
        reg = int(reg) & 15
        self.vmsk[reg] = int(value) & ((1 << self.lanes) - 1)

    def _imm(self, idx: int) -> int:
        idx = int(idx)
        return self.immediates[idx] if 0 <= idx < len(self.immediates) else 0

    def _vs(self, idx: int) -> int:
        idx = int(idx)
        return self.vscalar[idx] if 0 <= idx < len(self.vscalar) else 0

    # --------------------------------------------------------- operand values
    def _pair(self, lo_idx: int, hi_idx: int) -> int:
        return (self._imm(lo_idx) & 0xFFFF) | ((self._imm(hi_idx) & 0xFFFF) << 16)

    def _scalar_y(self, sel: int) -> int:
        sel = int(sel)
        if 0 <= sel < 32:
            return self._sread(sel) if sel < self.sreg_count else 0
        if 32 <= sel <= 35:
            return 0
        if 36 <= sel <= 39:
            return 0xFFFFFFFF
        if 40 <= sel <= 43:
            return (self._imm(sel - 40) & 0xFFFF) << 16
        if sel == 44:
            return self._pair(0, 1)
        if sel == 45:
            return self._pair(2, 3)
        consts = {
            46: 0x100, 47: 0xFFFFFFFF, 48: 0, 49: 1, 50: 2, 51: 3,
            52: 4, 53: 5, 54: 6, 55: 7, 56: 8, 57: 0x10, 58: 0x18,
            59: 0x20, 60: 0x30, 61: 0x40, 62: 0x60, 63: 0x80,
        }
        return consts.get(sel, 0)

    def _vector_y(self, op: Any, vfc: bool) -> List[int]:
        sel = int(getattr(op, "y_src", 0))
        if vfc:
            if sel == 0:
                return list(self._vread(getattr(op, "y_vreg", 0)))
            if sel == 1:
                return list(range(self.lanes))
            if sel == 2:
                val = 1
            elif sel == 3:
                val = 0xFFFFFFFF
            elif sel == 4:
                val = 0
            elif sel == 5:
                val = F32_ONE
            elif sel == 6:
                val = F32_NEG_ONE
            elif sel == 7:
                val = F32_HALF
            elif 8 <= sel <= 13:
                val = self._imm(sel - 8) & 0xFFFF
            elif 14 <= sel <= 19:
                val = 0xFFFF0000 | (self._imm(sel - 14) & 0xFFFF)
            elif 20 <= sel <= 25:
                val = (self._imm(sel - 20) & 0xFFFF) << 16
            elif sel == 26:
                val = self._pair(0, 1)
            elif sel == 27:
                val = self._pair(2, 3)
            elif sel == 28:
                val = self._pair(4, 5)
            elif 29 <= sel <= 32:
                val = self._vs(sel - 29)
            else:
                val = 0
            return [u32(val)] * self.lanes

        # VXC VectorY (shared isa enum)
        if sel == 0:
            return list(self._vread(getattr(op, "y_vreg", 0)))
        if sel == 1:
            val = 1
        elif sel == 2:
            val = 0xFFFFFFFF
        elif sel == 3:
            val = 0
        elif sel == 4:
            val = F32_ONE
        elif sel == 5:
            val = F32_NEG_ONE
        elif sel == 6:
            val = F32_HALF
        elif 7 <= sel <= 12:
            val = self._imm(sel - 7) & 0xFFFF
        elif 13 <= sel <= 18:
            val = 0xFFFF0000 | (self._imm(sel - 13) & 0xFFFF)
        elif 19 <= sel <= 24:
            val = (self._imm(sel - 19) & 0xFFFF) << 16
        elif sel == 25:
            val = self._pair(0, 1)
        elif sel == 26:
            val = self._pair(2, 3)
        elif sel == 27:
            val = self._pair(4, 5)
        elif 28 <= sel <= 31:
            val = self._vs(sel - 28)
        else:
            val = 0
        return [u32(val)] * self.lanes

    def _vector_source(self, sel: int) -> int:
        """VXC VectorSource (0 ZERO, 1..4 VS0..3, 5..10 IMM0..5)."""
        sel = int(sel)
        if sel == 0:
            return 0
        if 1 <= sel <= 4:
            return self._vs(sel - 1)
        if 5 <= sel <= 10:
            return self._imm(sel - 5)
        return 0

    def _operand(self, sel: int) -> int:
        """VXC Operand (0 ZERO, 1..4 VS0..3, 5..10 IMM0..5)."""
        return self._vector_source(sel)

    def _predicate_or(self, sel: int) -> bool:
        sel = int(sel)
        if 0 <= sel <= 13:
            return self._pread(sel)
        if sel == 14:
            return True
        if sel == 15:
            return False
        if 16 <= sel <= 29:
            return not self._pread(sel - 16)
        if sel == 30:
            return False
        if sel == 31:
            return True
        return False

    def _slot_active(self, slot: Any, kind: str) -> bool:
        pred = int(getattr(slot, "predication", 14))
        if pred == 14:
            active = True
        elif pred == 15:
            active = False
        elif 0 <= pred < 14:
            active = self._pread(pred)
        else:
            active = False
        if kind in ("scalar", "scalar_misc", "dma", "stream"):
            if bool(getattr(slot, "predication_inversion", False)):
                active = not active
        return active

    # ------------------------------------------------------------ decode / run
    @staticmethod
    def decode_vxc_body(image: bytes) -> List[Any]:
        from vxcasm import VxcRuntime
        from vxc_codec import decode_body
        rt = VxcRuntime()
        return list(decode_body(rt, image).bundles)

    @staticmethod
    def decode_vfc_body(program: str, image: bytes) -> List[Any]:
        from vfcasm import VfcRuntime
        rt = VfcRuntime(program=program)
        return list(rt.decode_bundles(image).bundles)

    def run_vxc_image(self, image: bytes, *, max_bundles: Optional[int] = None
                      ) -> "V5EEmulator":
        bundles = self.decode_vxc_body(image)
        if max_bundles is not None:
            bundles = bundles[:max_bundles]
        return self.run_bundles(bundles, isa="vxc")

    def run_vfc_image(self, program: str, image: bytes, *,
                      max_bundles: Optional[int] = None) -> "V5EEmulator":
        bundles = self.decode_vfc_body(program, image)
        if max_bundles is not None:
            bundles = bundles[:max_bundles]
        return self.run_bundles(bundles, isa="vfc", program=program)

    def run_bundles(self, bundles: Sequence[Any], *, isa: str,
                    program: Optional[str] = None) -> "V5EEmulator":
        isa = isa.lower()
        if isa not in ("vxc", "vfc"):
            raise ValueError("isa must be 'vxc' or 'vfc'")
        for idx, bundle in enumerate(bundles):
            if self.halted:
                break
            self.step_bundle(bundle, isa=isa, program=program, index=idx)
        return self

    def step_bundle(self, bundle: Any, *, isa: str,
                    program: Optional[str] = None, index: int = 0) -> None:
        self._begin_bundle(bundle)
        try:
            slots = (self._iter_vxc_slots(bundle) if isa == "vxc"
                     else self._iter_vfc_slots(bundle, program or "scs"))
            for slot_name, slot_kind, slot in slots:
                inst_oneof = slot.WhichOneof("inst") if self._has_inst(slot) else None
                if not inst_oneof:
                    continue
                if not self._slot_active(slot, slot_kind):
                    continue
                op = getattr(slot, inst_oneof)
                self.coverage[(isa, slot_kind, inst_oneof)] += 1
                if self.trace_enabled:
                    self.trace_events.append({
                        "bundle": index,
                        "isa": isa,
                        "slot": slot_name,
                        "kind": slot_kind,
                        "op": inst_oneof,
                    })
                try:
                    self._exec_op(isa, slot_kind, inst_oneof, op, program or "scs")
                except UnsupportedInstruction:
                    if self.skip_unsupported:
                        self.unsupported_ops.append((isa, slot_kind, inst_oneof))
                        continue
                    raise
                self.instructions_executed += 1
            self.bundles_executed += 1
        finally:
            self._end_bundle()

    @staticmethod
    def _has_inst(slot: Any) -> bool:
        try:
            return slot.DESCRIPTOR.oneofs_by_name.get("inst") is not None
        except Exception:
            return True

    @staticmethod
    def _iter_vxc_slots(bundle: Any) -> Iterable[Tuple[str, str, Any]]:
        for name in ("vector_alu_0", "vector_alu_1", "vector_alu_2", "vector_alu_3"):
            if bundle.HasField(name):
                yield name, "vector_alu", getattr(bundle, name)
        for name in ("vector_extended_0", "vector_extended_1"):
            if bundle.HasField(name):
                yield name, "vector_extended", getattr(bundle, name)
        for name in ("vector_result_0", "vector_result_1"):
            if bundle.HasField(name):
                yield name, "vector_result", getattr(bundle, name)
        if bundle.HasField("scalar_alu"):
            sb = bundle.scalar_alu
            for name in ("scalar_alu_0", "scalar_alu_1"):
                if sb.HasField(name):
                    yield name, "scalar", getattr(sb, name)
        if bundle.HasField("dma"):
            yield "dma", "dma", bundle.dma
        for name in ("vector_load_0", "vector_load_1", "vector_load_2"):
            if bundle.HasField(name):
                yield name, "vector_load", getattr(bundle, name)
        if bundle.HasField("vector_store"):
            yield "vector_store", "vector_store", bundle.vector_store

    @staticmethod
    def _iter_vfc_slots(bundle: Any, program: str) -> Iterable[Tuple[str, str, Any]]:
        if bundle.HasField("scalar_alu"):
            sb = bundle.scalar_alu
            for name in ("scalar_alu_0", "scalar_alu_1"):
                if sb.HasField(name):
                    yield name, "scalar", getattr(sb, name)
        if bundle.HasField("dma"):
            yield "dma", "dma", bundle.dma
        if bundle.HasField("scalar_misc"):
            yield "scalar_misc", "scalar_misc", bundle.scalar_misc
        if bundle.HasField("stream"):
            yield "stream", "stream", bundle.stream
        if program == "tec":
            for name in ("vector_alu_0", "vector_alu_1", "vector_alu_2"):
                if bundle.HasField(name):
                    yield name, "vector_alu", getattr(bundle, name)
            if bundle.HasField("vector_load"):
                yield "vector_load", "vector_load", bundle.vector_load
            if bundle.HasField("vector_store"):
                yield "vector_store", "vector_store", bundle.vector_store
            if bundle.HasField("vector_result"):
                yield "vector_result", "vector_result", bundle.vector_result
            if bundle.HasField("vector_extended"):
                yield "vector_extended", "vector_extended", bundle.vector_extended

    # --------------------------------------------------------------- dispatch
    def _exec_op(self, isa: str, kind: str, opname: str, op: Any,
                 program: str) -> None:
        if kind == "scalar":
            self._exec_scalar(opname, op, isa)
        elif kind == "scalar_misc":
            self._exec_scalar_misc(opname, op)
        elif kind == "vector_alu":
            self._exec_vector_alu(opname, op, isa)
        elif kind == "vector_load":
            self._exec_vector_load(opname, op, isa)
        elif kind == "vector_store":
            self._exec_vector_store(opname, op, isa)
        elif kind == "vector_result":
            self._exec_vector_result(opname, op, isa)
        elif kind == "vector_extended":
            self._exec_vector_extended(opname, op, isa)
        elif kind == "dma":
            self._exec_dma(opname, op, isa)
        elif kind == "stream":
            self._exec_stream(opname, op)
        else:
            raise UnsupportedInstruction(isa, kind, opname, "unknown slot kind")

    # ---------------------------------------------------------- scalar helpers
    @staticmethod
    def _fld(op: Any, name: str, default: Any = 0) -> Any:
        return getattr(op, name, default)

    def _scalar_unsupported(self, isa: str, opname: str, why: str) -> None:
        raise UnsupportedInstruction(isa, "scalar", opname, why)

    def _exec_scalar(self, opname: str, op: Any, isa: str) -> None:
        f = self._fld
        # ---- control / special registers
        if opname in ("halt", "halt_yield", "halt_yield_conditional"):
            self.halted = True
            return
        if opname == "delay":
            self.cycles += int(f(op, "delay_count"))
            return
        if opname in ("branch_absolute", "branch_relative", "branch_absolute_clear_ibuf"):
            self._scalar_unsupported(isa, opname, "branch target is not carried in the proto op fields")
        if opname.startswith("call_") or opname.startswith("task_request"):
            self._scalar_unsupported(isa, opname, "call/task target/ABI is not modelled")
        if opname == "set_tag":
            self.special["tag"] = self._scalar_y(f(op, "y"))
            return
        if opname.startswith("read_register_"):
            dest = int(f(op, "dest"))
            key_map = {
                "read_register_lcc_low": ("lcc", 32), "read_register_lcc_high": ("lcc", 64),
                "read_register_gtc_low": ("gtc", 32), "read_register_gtc_high": ("gtc", 64),
                "read_register_yield_request": ("yield_request", 32),
                "read_register_tag": ("tag", 32),
                "read_register_tracemark": ("tracemark", 32),
                "read_register_sparse_core_id": ("sparse_core_id", 32),
                "read_register_tileid": ("tileid", 32),
                "read_register_task_bitmap": ("task_bitmap", 32),
                "read_register_fence_status": ("fence_status", 32),
                "read_register_dif_depth_register": ("dif_depth", 32),
                "read_register_dma_credit_register": ("dma_credit", 32),
            }
            if opname in key_map:
                key, what = key_map[opname]
                val = self.special.get(key, 0)
                if what == 32:
                    val &= MASK32
                else:
                    val >>= 32
                self._swrite(dest, val)
                return
            self._scalar_unsupported(isa, opname, "unknown special register")

        # ---- register-scalar ALU / comparisons
        if opname.startswith("compare_") or opname in (
                "is_inf_or_nan", "carry_out_from_integer_unsigned"):
            pdst = int(f(op, "pdst"))
            if opname == "is_inf_or_nan":
                x = self._sread(int(f(op, "x")))
                fx = _fbits(x)
                res = (math.isinf(fx) or math.isnan(fx))
            elif opname == "carry_out_from_integer_unsigned":
                sx = self._sread(int(f(op, "x")))
                sy = self._scalar_y(f(op, "y"))
                res = (sx + sy) > MASK32
            else:
                sx = self._sread(int(f(op, "x")))
                sy = self._scalar_y(f(op, "y"))
                if opname.startswith("compare_floating_point_"):
                    cond = opname[len("compare_floating_point_"):]
                    res = _float_compare(cond, sy, sx)
                elif opname.startswith("compare_signed_integer_"):
                    cond = opname[len("compare_signed_integer_"):]
                    res = _signed_compare(cond, sy, sx)
                elif opname.startswith("compare_unsigned_integer_"):
                    cond = opname[len("compare_unsigned_integer_"):]
                    res = _unsigned_compare(cond, sy, sx)
                else:
                    cond = opname[len("compare_integer_"):]
                    res = _signed_compare(cond, sy, sx)
            self._pwrite(pdst, res)
            return
        if opname == "predicate_or":
            res = self._predicate_or(f(op, "px")) or self._predicate_or(f(op, "py"))
            self._pwrite(int(f(op, "pdst")), res)
            return

        if opname == "move_y":
            self._swrite(int(f(op, "dest")), self._scalar_y(f(op, "y")))
            return
        if opname == "convert_int32_to_float32":
            self._swrite(int(f(op, "dest")),
                         _bitsf(float(s32(self._scalar_y(f(op, "y"))))))
            return
        if opname == "convert_float32_to_int32":
            self._swrite(int(f(op, "dest")),
                         _float_to_int32(_fbits(self._scalar_y(f(op, "y")))))
            return
        if opname in ("count_leading_zeros",):
            self._swrite(int(f(op, "dest")), _clz32(self._scalar_y(f(op, "y"))))
            return
        if opname in ("ceiling", "floor"):
            y = _fbits(self._scalar_y(f(op, "y")))
            r = math.ceil(y) if opname == "ceiling" else math.floor(y)
            self._swrite(int(f(op, "dest")), _bitsf(float(r)))
            return
        if opname in ("integer_add", "integer_add_with_overflow_check",
                      "integer_subtract_y_x", "integer_subtract_y_x_with_overflow_check",
                      "bitwise_and", "bitwise_or", "bitwise_xor",
                      "logical_shift_left_x_by_y_places",
                      "arithmetic_shift_left_x_by_y_places_check_overflow",
                      "logical_shift_right_x_by_y_places",
                      "arithmetic_shift_right_x_by_y_places",
                      "max_of_two_floating_point_values", "min_of_two_floating_point_values",
                      "max_of_two_unsigned_int_values", "min_of_two_unsigned_int_values",
                      "floating_point_multiply", "multiply_32_bit_integers",
                      "multiply_32_bit_unsigned_ints_returning_high_half",
                      "floating_point_add", "floating_point_subtract_y_x"):
            dest = int(f(op, "dest"))
            sx = self._sread(int(f(op, "x")))
            sy = self._scalar_y(f(op, "y"))
            if opname.startswith("integer_add"):
                res = sx + sy
            elif opname.startswith("integer_subtract_y_x"):
                res = sy - sx
            elif opname == "bitwise_and":
                res = sx & sy
            elif opname == "bitwise_or":
                res = sx | sy
            elif opname == "bitwise_xor":
                res = sx ^ sy
            elif opname == "logical_shift_left_x_by_y_places":
                res = sx << (sy & 31)
            elif opname == "arithmetic_shift_left_x_by_y_places_check_overflow":
                res = sx << (sy & 31)
            elif opname == "logical_shift_right_x_by_y_places":
                res = u32(sx) >> (sy & 31)
            elif opname == "arithmetic_shift_right_x_by_y_places":
                res = s32(sx) >> (sy & 31)
            elif opname == "max_of_two_floating_point_values":
                res = _bitsf(max(_fbits(sx), _fbits(sy)))
            elif opname == "min_of_two_floating_point_values":
                res = _bitsf(min(_fbits(sx), _fbits(sy)))
            elif opname == "max_of_two_unsigned_int_values":
                res = max(u32(sx), u32(sy))
            elif opname == "min_of_two_unsigned_int_values":
                res = min(u32(sx), u32(sy))
            elif opname == "floating_point_multiply":
                res = _bitsf(_f32(_fbits(sx) * _fbits(sy)))
            elif opname == "floating_point_add":
                res = _bitsf(_f32(_fbits(sx) + _fbits(sy)))
            elif opname == "floating_point_subtract_y_x":
                res = _bitsf(_f32(_fbits(sy) - _fbits(sx)))
            elif opname == "multiply_32_bit_integers":
                res = s32(sx) * s32(sy)
            elif opname == "multiply_32_bit_unsigned_ints_returning_high_half":
                res = (u32(sx) * u32(sy)) >> 32
            else:
                res = 0
            self._swrite(dest, res)
            return
        if opname in ("divide_with_remainder_x_y_push_quotient",
                      "divide_with_remainder_x_y_push_remainder",
                      "divide_with_remainder_x_y"):
            x = u32(self._sread(int(f(op, "x"))))
            y = u32(self._scalar_y(f(op, "y")))
            if y == 0:
                q, rem = 0, 0
            else:
                q, rem = x // y, x % y
            if opname.endswith("push_quotient"):
                self.fifos["drf"].append(q)
            elif opname.endswith("push_remainder"):
                self.fifos["drf"].append(rem)
            else:
                self.fifos["drf"].append(q)
                self.fifos["drf"].append(rem)
            return
        if opname == "scalar_store_x_to_smem_y":
            addr = self._scalar_y(f(op, "y"))
            self.memory.write_u32(addr, self._sread(int(f(op, "x"))))
            return
        if opname == "scalar_load_smem_y":
            dest = int(f(op, "dest"))
            addr = self._scalar_y(f(op, "y"))
            self._swrite(dest, self.memory.read_u32(addr))
            return
        if opname == "scalar_load_smem_x_y":
            dest = int(f(op, "dest"))
            addr = u32(self._sread(int(f(op, "x"))) + self._scalar_y(f(op, "y")))
            self._swrite(dest, self.memory.read_u32(addr))
            return
        if opname in ("scalar_load_circular_buffer",
                      "scalar_load_circular_buffer_post_update"):
            dest = int(f(op, "dest"))
            x = int(f(op, "x"))
            y = int(f(op, "y"))
            key = u32(self._sread(x))
            addr = self.cbreg.get(key, y)
            self._swrite(dest, self.memory.read_u32(addr))
            if opname.endswith("post_update"):
                self.cbreg[key] = u32(addr + 4)
            return
        if opname in ("scalar_store_circular_buffer",
                      "scalar_store_circular_buffer_post_update"):
            x = int(f(op, "x"))
            y = int(f(op, "y"))
            key = u32(self._sread(x))
            addr = self.cbreg.get(key, y)
            self.memory.write_u32(addr, self._sread(int(f(op, "dest"))))
            if opname.endswith("post_update"):
                self.cbreg[key] = u32(addr + 4)
            return
        if opname.startswith("pop_"):
            fifo_name = {"pop_v2s": "v2s", "pop_drf": "drf",
                         "pop_rcmf": "rcmf"}.get(opname)
            dest = int(f(op, "dest"))
            q = self.fifos[fifo_name] if fifo_name else deque()
            val = q.popleft() if q else 0
            if isinstance(val, (list, tuple)):
                val = val[0] if val else 0
            self._swrite(dest, int(val) if not isinstance(val, bool) else int(val))
            return
        if opname.startswith("scalar_fence"):
            self.fences.append((self.cycles, opname))
            return
        if opname in ("set_prefetch_depth", "set_indirect_filter_value",
                      "set_dma_credit", "set_dma_throttle_sflag_range"):
            key = {
                "set_prefetch_depth": "prefetch_depth",
                "set_indirect_filter_value": "indirect_filter",
                "set_dma_credit": "dma_credit",
                "set_dma_throttle_sflag_range": "dma_throttle",
            }[opname]
            self.special[key] = self._scalar_y(f(op, "y"))
            return
        if opname == "descriptor_based_dma":
            # Descriptor-based DMA is represented as a synchronous no-op
            # marker; concrete simple/strided DMA is handled by the DMA slot.
            self.dma_ops.append({"descriptor": self._scalar_y(f(op, "y"))})
            return
        if opname in ("read_cbreg", "write_cbreg", "add_cbreg", "read_dreg", "write_dreg"):
            self._exec_cbreg_dreg(opname, op)
            return
        raise UnsupportedInstruction(isa, "scalar", opname)

    def _exec_cbreg_dreg(self, opname: str, op: Any) -> None:
        f = self._fld
        if opname == "read_cbreg":
            dest = int(f(op, "dest"))
            key = (u32(f(op, "cbreg_metadata")) << 32) | u32(f(op, "x"))
            self._swrite(dest, self.cbreg.get(key, 0))
        elif opname == "write_cbreg":
            dest = int(f(op, "dest"))
            key = (u32(f(op, "cbreg_metadata")) << 32) | u32(f(op, "y"))
            self.cbreg[key] = self._sread(dest)
        elif opname == "add_cbreg":
            y = u32(f(op, "y"))
            dest = int(f(op, "dest"))
            self.cbreg[y] = u32(self.cbreg.get(y, 0) + self._sread(dest))
        elif opname == "read_dreg":
            y = u32(f(op, "y"))
            dest = int(f(op, "dest"))
            self._swrite(dest, self.dreg.get(y, 0))
        elif opname == "write_dreg":
            dest = int(f(op, "dest"))
            y = u32(f(op, "y"))
            self.dreg[dest] = self._sread(dest) if y < 2 else y

    # -------------------------------------------------------- scalar misc ops
    def _sync_state(self, flag: int) -> List[Any]:
        st = self.sync_flags.get(u32(flag))
        if st is None:
            st = [0, False, False]
            self.sync_flags[u32(flag)] = st
        return st

    def _sync_compare(self, kind: str, value: int, operand: int, done: bool) -> bool:
        if kind == "done":
            return done
        if kind == "not_done":
            return not done
        if kind.endswith("_or_done"):
            if done:
                return True
            kind = kind[:-len("_or_done")]
        return {
            "equal": value == operand, "eq": value == operand,
            "not_equal": value != operand, "neq": value != operand,
            "greater": value > operand, "gt": value > operand,
            "greater_or_equal": value >= operand, "gte": value >= operand,
            "less": value < operand, "lt": value < operand,
            "less_or_equal": value <= operand, "lte": value <= operand,
        }.get(kind, False)

    def _sync_require(self, flag: int, cond: str, operand: int = 0) -> None:
        st = self._sync_state(flag)
        if not self._sync_compare(cond, int(st[0]), int(operand), bool(st[1])):
            raise V5EExecutionError(
                "sync wait on flag %d failed (value=%d done=%s, want %s %d)" %
                (flag, int(st[0]), bool(st[1]), cond, operand))

    def _exec_scalar_misc(self, opname: str, op: Any) -> None:
        f = self._fld
        if opname in ("core_interrupt", "set_tracemark", "trace"):
            if opname == "set_tracemark":
                self.special["tracemark"] = self._sread(int(f(op, "y")))
            self.fences.append((self.cycles, opname))
            return
        if opname.startswith("sync_watch_wait"):
            return
        if opname in ("sync_watch_end", "sync_watch_end_select"):
            return
        if opname.startswith("sync_watch_"):
            rest = opname[len("sync_watch_"):]
            flag = self._sread(int(f(op, "x")))
            operand = self._sread(int(f(op, "y"))) if "y" in rest or hasattr(op, "y") else 0
            self._sync_require(flag, rest.replace("not_done", "not_done"), operand)
            return
        if opname.startswith("yieldable_sync_"):
            rest = opname[len("yieldable_sync_"):]
            flag = self._sread(int(f(op, "x")))
            operand = self._sread(int(f(op, "y"))) if hasattr(op, "y") else 0
            self._sync_require(flag, rest, operand)
            return
        if opname.startswith("sync_"):
            rest = opname[len("sync_"):]
            if rest == "barrier":
                self.fences.append((self.cycles, "sync_barrier"))
                return
            if rest.startswith(("set_", "add_", "read_")):
                pass
            else:
                flag = self._sread(int(f(op, "x")))
                operand = self._sread(int(f(op, "y"))) if hasattr(op, "y") else 0
                self._sync_require(flag, rest, operand)
                return

        if opname in ("set_sync_flag", "set_sync_done", "add_sync_flag", "add_sync_done",
                      "set_other_sync_flag", "set_other_sync_done",
                      "add_other_sync_flag", "add_other_sync_done",
                      "set_both_sync_flag", "set_both_sync_done", "add_both_sync_flag",
                      "add_both_sync_done", "set_sync_flag_public_access"):
            flag = self._sread(int(f(op, "x")))
            operand = self._sread(int(f(op, "y")))
            st = self._sync_state(flag)
            if opname.startswith("add_"):
                st[0] = u32(int(st[0]) + operand)
            elif opname == "set_sync_flag_public_access":
                st[2] = bool(operand)
            else:
                st[0] = operand
            if opname.endswith("_done") or "sync_done" in opname:
                # *_set_done/_add_done mark done; sync_flag variants do not.
                if "set_done" in opname or "sync_done" in opname:
                    st[1] = True
            if "inverted" in opname:
                st[1] = False
            return
        if opname in ("read_sync_state_value", "read_sync_state_done"):
            if not hasattr(self, "_last_sync_flag"):
                self._last_sync_flag = 0
            st = self._sync_state(self._last_sync_flag)
            if opname.endswith("value"):
                self._swrite(int(f(op, "dest")), int(st[0]))
            else:
                self._pwrite(int(f(op, "pdst")), bool(st[1]))
            return
        if opname in ("read_sync_flag", "read_sync_done", "read_sync_public_access"):
            flag = self._sread(int(f(op, "y")))
            st = self._sync_state(flag)
            self._last_sync_flag = flag
            dest = int(f(op, "dest"))
            if opname == "read_sync_flag":
                self._swrite(dest, int(st[0]))
            elif opname == "read_sync_done":
                self._swrite(dest, int(bool(st[1])))
            else:
                self._swrite(dest, int(bool(st[2])))
            return
        if opname.startswith("atomic_tile_") or opname.startswith("atomic_remote_"):
            addr = self._sread(int(f(op, "x")))
            val = self._sread(int(f(op, "y")))
            old = self.memory.read_u32(addr)
            is_add = "add" in opname
            self.memory.write_u32(addr, u32(old + val if is_add else val))
            if "set_done" in opname:
                flag = u32(addr)
                st = self._sync_state(flag)
                st[1] = "inverted" not in opname
            return
        if opname == "smem_fetch_and_add":
            addr = self._sread(int(f(op, "x")))
            val = self._sread(int(f(op, "y")))
            old = self.memory.read_u32(addr)
            self.memory.write_u32(addr, u32(old + val))
            self._swrite(int(f(op, "dest")), old)
            return
        if opname == "push_scmf":
            self.fifos["scmf"].append(self._sread(int(f(op, "y"))))
            return

        # scalar-misc ALU uses register indices in both x and y.
        if opname in (
            "integer_add", "integer_add_with_overflow_check",
            "integer_subtract_y_x", "integer_subtract_y_x_with_overflow_check",
            "bitwise_and", "bitwise_or", "bitwise_xor",
            "logical_shift_left_x_by_y_places",
            "arithmetic_shift_left_x_by_y_places_check_overflow",
            "logical_shift_right_x_by_y_places",
            "arithmetic_shift_right_x_by_y_places",
            "max_of_two_unsigned_int_values", "min_of_two_unsigned_int_values",
            "move_y", "count_leading_zeros",
        ):
            sx = self._sread(int(f(op, "x")))
            sy = self._sread(int(f(op, "y")))
            dest = int(f(op, "dest"))
            if opname.startswith("integer_add"):
                res = sx + sy
            elif opname.startswith("integer_subtract_y_x"):
                res = sy - sx
            elif opname == "bitwise_and":
                res = sx & sy
            elif opname == "bitwise_or":
                res = sx | sy
            elif opname == "bitwise_xor":
                res = sx ^ sy
            elif opname == "logical_shift_left_x_by_y_places":
                res = sx << (sy & 31)
            elif opname == "arithmetic_shift_left_x_by_y_places_check_overflow":
                res = sx << (sy & 31)
            elif opname == "logical_shift_right_x_by_y_places":
                res = u32(sx) >> (sy & 31)
            elif opname == "arithmetic_shift_right_x_by_y_places":
                res = s32(sx) >> (sy & 31)
            elif opname == "max_of_two_unsigned_int_values":
                res = max(u32(sx), u32(sy))
            elif opname == "min_of_two_unsigned_int_values":
                res = min(u32(sx), u32(sy))
            elif opname == "move_y":
                res = sy
            elif opname == "count_leading_zeros":
                res = _clz32(sy)
            else:
                res = 0
            self._swrite(dest, res)
            return
        if opname.startswith("compare_") or opname in (
                "carry_out_from_integer_unsigned", "predicate_or"):
            if opname == "predicate_or":
                res = self._predicate_or(f(op, "px")) or self._predicate_or(f(op, "py"))
                self._pwrite(int(f(op, "pdst")), res)
                return
            sx = self._sread(int(f(op, "x")))
            sy = self._sread(int(f(op, "y")))
            pdst = int(f(op, "pdst"))
            if opname == "carry_out_from_integer_unsigned":
                res = (sx + sy) > MASK32
            elif opname.startswith("compare_signed_integer_"):
                res = _signed_compare(opname[len("compare_signed_integer_"):], sy, sx)
            elif opname.startswith("compare_unsigned_integer_"):
                res = _unsigned_compare(opname[len("compare_unsigned_integer_"):], sy, sx)
            elif opname.startswith("compare_integer_"):
                res = _signed_compare(opname[len("compare_integer_"):], sy, sx)
            else:
                res = False
            self._pwrite(pdst, res)
            return
        raise UnsupportedInstruction("vfc", "scalar_misc", opname)

    # ---------------------------------------------------------- vector ALU ops
    def _exec_vector_alu(self, opname: str, op: Any, isa: str) -> None:
        vfc = (isa == "vfc")
        f = self._fld

        if opname == "lane_id":
            if hasattr(op, "dest"):
                self._vwrite(int(f(op, "dest")), list(range(self.lanes)))
            return
        has_x = hasattr(op, "x")
        x = list(self._vread(int(f(op, "x")))) if has_x else [0] * self.lanes
        y = self._vector_y(op, vfc) if hasattr(op, "y_src") else [0] * self.lanes
        dest = int(f(op, "dest")) if hasattr(op, "dest") else None

        # EUP operations have only x and push results into the EUP result queue.
        if opname in ("reciprocal_sqrt", "pow_two", "log_two", "tanh",
                      "shifted_sigmoid", "reciprocal"):
            vals = []
            for a in x:
                fa = _fbits(a)
                try:
                    if opname == "reciprocal_sqrt":
                        r = 1.0 / math.sqrt(fa)
                    elif opname == "pow_two":
                        r = 2.0 ** fa
                    elif opname == "log_two":
                        r = math.log2(fa)
                    elif opname == "tanh":
                        r = math.tanh(fa)
                    elif opname == "shifted_sigmoid":
                        r = 1.0 / (1.0 + math.exp(-fa))
                    else:
                        r = 1.0 / fa
                except (ValueError, OverflowError, ZeroDivisionError):
                    r = float("nan") if math.isnan(fa) else (
                        float("inf") if fa >= 0 else float("-inf"))
                vals.append(_bitsf(_f32(r)))
            self.fifos["eup"].append(vals[0] if vals else 0)
            return
        if opname == "eup_push":
            self.fifos["eup"].append(x[0] if x else 0)
            return

        if opname == "vector_move":
            if dest is not None:
                self._vwrite(dest, y)
            return
        if opname == "push_v2s":
            self.fifos["v2s"].append(list(x))
            return
        if opname == "create_mask":
            if dest is not None:
                vals = [1 if v else 0 for v in y]
                self._vwrite(dest, vals)
            return
        if opname == "create_sublane_mask":
            if dest is not None:
                vals = []
                for v in y:
                    m = 0
                    for i in range(8):
                        if (v >> (i * 4)) & 0xF:
                            m |= 1 << i
                    vals.append(m)
                self._vwrite(dest, vals)
            return

        if opname.startswith("vmsk_"):
            self._exec_vmsk(opname, op)
            return

        # Mask selects.
        m = re.match(r"vector_select_(not_)?vmsk(\d+)$", opname)
        if m or opname == "vector_select_predicate":
            if m:
                neg = bool(m.group(1))
                mask = self._vmread(int(m.group(2)))
            else:
                neg = False
                mask = (1 << self.lanes) - 1 if self.preg[0] else 0
            vals = []
            for lane in range(self.lanes):
                choose_x = bool((mask >> lane) & 1)
                if neg:
                    choose_x = not choose_x
                vals.append(x[lane] if choose_x else y[lane])
            if dest is not None:
                self._vwrite(dest, vals)
            return

        # Shift/arithmetic/bitwise.
        if opname == "vector_integer_add":
            vals = [a + b for a, b in zip(x, y)]
        elif opname == "vector_float_add":
            vals = [_bitsf(_f32(_fbits(a) + _fbits(b))) for a, b in zip(x, y)]
        elif opname == "vector_integer_subtract":
            vals = [a - b for a, b in zip(x, y)]
        elif opname == "vector_float_subtract":
            vals = [_bitsf(_f32(_fbits(a) - _fbits(b))) for a, b in zip(x, y)]
        elif opname == "vector_float_subtract_y_x":
            vals = [_bitsf(_f32(_fbits(b) - _fbits(a))) for a, b in zip(x, y)]
        elif opname == "vector_integer_multiply":
            vals = [a * b for a, b in zip(x, y)]
        elif opname == "vector_float_multiply":
            vals = [_bitsf(_f32(_fbits(a) * _fbits(b))) for a, b in zip(x, y)]
        elif opname == "vector_multiply_32_bit_unsigned_ints_returning_high_half":
            vals = [(u32(a) * u32(b)) >> 32 for a, b in zip(x, y)]
        elif opname == "vector_bitwise_and":
            vals = [a & b for a, b in zip(x, y)]
        elif opname == "vector_bitwise_or":
            vals = [a | b for a, b in zip(x, y)]
        elif opname == "vector_bitwise_xor":
            vals = [a ^ b for a, b in zip(x, y)]
        elif opname == "vector_logical_shift_left":
            vals = [a << (b & 31) for a, b in zip(x, y)]
        elif opname == "vector_logical_shift_right":
            vals = [u32(a) >> (b & 31) for a, b in zip(x, y)]
        elif opname == "vector_arithmetic_shift_right":
            vals = [s32(a) >> (b & 31) for a, b in zip(x, y)]
        elif opname == "vector_population_count":
            vals = [a.bit_count() for a in x]
        elif opname == "vector_count_leading_zeros":
            vals = [_clz32(a) for a in x]
        elif opname == "vector_float_max":
            vals = [_bitsf(max(_fbits(a), _fbits(b))) for a, b in zip(x, y)]
        elif opname == "vector_float_min":
            vals = [_bitsf(min(_fbits(a), _fbits(b))) for a, b in zip(x, y)]
        elif opname == "vector_relux":
            vals = [a if s32(a) >= 0 else b for a, b in zip(x, y)]
        elif opname == "vector_clamp":
            vals = [min(max(s32(a), -abs(s32(b))), abs(s32(b))) for a, b in zip(x, y)]
        elif opname in ("vector_ceiling", "vector_floor", "vector_ceil"):
            vals = []
            for a in x:
                fa = _fbits(a)
                r = math.ceil(fa) if "ceil" in opname else math.floor(fa)
                vals.append(_bitsf(_f32(float(r))))
        elif opname == "vector_convert_int32_to_f32":
            vals = [_bitsf(_f32(float(s32(a)))) for a in x]
        elif opname == "vector_convert_f32_to_int32":
            vals = [_float_to_int32(_fbits(a)) for a in x]
        elif (opname.startswith("vector_convert_f32_to_")
              and opname.removesuffix("_stochastic").endswith(
                  ("bf8", "if8", "bf16", "hf16"))):
            fmt = opname.removesuffix("_stochastic").rsplit("_", 1)[1]
            vals = []
            for a in x:
                if fmt in ("bf16", "bf8"):
                    bits = u32(a) & 0xFFFF0000 if fmt == "bf16" else u32(a) & 0xFFFF0000
                    vals.append(bits)
                elif fmt in ("hf16",):
                    fa = _fbits(a)
                    try:
                        packed = struct.pack("<e", fa)
                        vals.append(struct.unpack("<H", packed)[0])
                    except OverflowError:
                        vals.append(0x7C00 if fa >= 0 else 0xFC00)
                else:  # if8: signed-ish 8-bit quantized scale
                    vals.append(u32(int(max(-128, min(127, _fbits(a))))))
        elif re.match(r"pack_.*_interleaved$", opname):
            bits = 16 if "16" in opname or "bf16" in opname else (
                8 if "8" in opname else (4 if "4" in opname else 16))
            vals = [self._pack_interleaved(a, b, bits) for a, b in zip(x, y)]
        elif re.match(r"pack_.*_compressed$", opname):
            bits = 16 if "16" in opname or "bf16" in opname else (
                8 if "8" in opname else (4 if "4" in opname else
                (2 if "2" in opname else (1 if "1" in opname else 16))))
            vals = [self._pack_compressed(a, b, bits) for a, b in zip(x, y)]
        elif opname.startswith("unpack_"):
            vals = [self._unpack_lane(a, opname) for a in x]
        elif opname in ("sublane_rotate", "sublane_permute"):
            vals = []
            for a, b in zip(x, y):
                rot = (b & 7) * 4
                if opname == "sublane_rotate":
                    vals.append(((a >> rot) | (a << (32 - rot))) & MASK32 if rot else a)
                else:
                    vals.append((a | ((a & 0xF) << 32)) >> rot & MASK32 if rot else a)
        elif opname == "vector_classify":
            vals = []
            for a in x:
                bits = u32(a)
                exp = (bits >> 23) & 0xFF
                frac = bits & 0x7FFFFF
                cls = (1 if bits >> 31 else 0)
                if exp == 0 and frac == 0:
                    cls |= 2
                elif exp == 0:
                    cls |= 4
                elif exp == 0xFF and frac == 0:
                    cls |= 16
                elif exp == 0xFF:
                    cls |= 32
                else:
                    cls |= 8
                vals.append(cls)
        elif opname in ("vector_float_inf_or_nan",):
            vals = [int(math.isinf(_fbits(a)) or math.isnan(_fbits(a))) for a in x]
        elif opname == "byte_nez":
            vals = []
            for b in y:
                m = 0
                for i in range(4):
                    if (b >> (8 * i)) & 0xFF:
                        m |= 1 << i
                vals.append(m)
        elif opname in ("vector_integer_eq", "vector_integer_neq",
                        "vector_integer_gt", "vector_integer_gte",
                        "vector_integer_lt", "vector_integer_lte"):
            cond = opname[len("vector_integer_"):]
            vals = [int(_signed_compare(cond, a, b)) for a, b in zip(x, y)]
        elif opname.startswith("vector_unsigned_"):
            cond = opname[len("vector_unsigned_"):]
            vals = [int(_unsigned_compare(cond, a, b)) for a, b in zip(x, y)]
        elif opname in ("vector_float_eq", "vector_float_neq", "vector_float_gt",
                        "vector_float_gte", "vector_float_lt", "vector_float_lte"):
            cond = opname[len("vector_float_"):]
            vals = [int(_float_compare(cond, a, b)) for a, b in zip(x, y)]
        elif opname in ("vector_float_total_lt", "vector_float_total_lte"):
            vals = []
            for a, b in zip(x, y):
                ka, kb = _float_total_key(a), _float_total_key(b)
                vals.append(int(ka < kb if opname.endswith("_lt") else ka <= kb))
        elif opname == "vector_integer_carry":
            vals = [int((u32(a) + u32(b)) > MASK32) for a, b in zip(x, y)]
        elif opname == "vector_mask_population_count":
            vals = [u32(a).bit_count() for a in x]
        elif opname == "vector_mask_prefix_sum":
            total = 0
            vals = []
            for a in x:
                total = u32(total + u32(a).bit_count())
                vals.append(total)
        elif opname == "vector_mask_count_trailing_zeros":
            vals = []
            for a in x:
                a = u32(a)
                vals.append((a & -a).bit_length() - 1 if a else 32)
        elif opname == "vector_broadcast":
            idx = (y[0] if y else 0) % self.lanes
            vals = [x[idx]] * self.lanes
        elif opname == "vector_rotate":
            n = (y[0] if y else 0) % self.lanes
            vals = x[n:] + x[:n] if n else list(x)
        elif opname == "vector_permute":
            vals = [x[int(y[i]) % self.lanes] for i in range(self.lanes)]
        elif opname == "vector_lane_left_shift_insert":
            shift_src = int(f(op, "shift_src")) & 31
            yv = list(self._vread(int(f(op, "y_vreg"))))
            vals = []
            for a, b in zip(x, yv):
                if shift_src == 0:
                    vals.append(a)
                else:
                    vals.append(((a << shift_src) | (u32(b) >> (32 - shift_src))) & MASK32)
        else:
            raise UnsupportedInstruction(isa, "vector_alu", opname)

        if dest is not None:
            self._vwrite(dest, vals)

    def _exec_vmsk(self, opname: str, op: Any) -> None:
        f = self._fld
        def resolve(sel: int) -> int:
            sel = int(sel)
            if 0 <= sel <= 15:
                return self._vmread(sel)
            table = {16: (1 << self.lanes) - 1, 17: 0x7F, 18: 0x3F, 19: 0x1F,
                     20: 0x0F, 21: 0x07, 22: 0x03, 23: 0x01}
            return table.get(sel, 0)
        dest = int(f(op, "dest"))
        if opname == "vmsk_move":
            v = resolve(f(op, "x_vmask"))
        elif opname == "vmsk_negate":
            v = ~resolve(f(op, "x_vmask"))
        else:
            a = resolve(f(op, "x_vmask"))
            b = resolve(f(op, "y_vmask"))
            if opname == "vmsk_and":
                v = a & b
            elif opname == "vmsk_or":
                v = a | b
            elif opname == "vmsk_xor":
                v = a ^ b
            elif opname == "vmsk_pack":
                v = ((a & 0xFFFF) | ((b & 0xFFFF) << 16))
            else:
                raise UnsupportedInstruction("vfc", "vector_alu", opname)
        self._vmwrite(dest, v)

    @staticmethod
    def _pack_interleaved(x: int, y: int, bits: int) -> int:
        bits = max(1, min(16, bits))
        mask = (1 << bits) - 1
        count = max(2, 32 // bits)
        half = count // 2
        out = 0
        pos = 0
        for i in range(half):
            out |= ((u32(x) >> (i * bits)) & mask) << pos
            pos += bits
            out |= ((u32(y) >> (i * bits)) & mask) << pos
            pos += bits
        return out & MASK32

    @staticmethod
    def _pack_compressed(x: int, y: int, bits: int) -> int:
        bits = max(1, min(16, bits))
        mask = (1 << bits) - 1
        count = max(2, 32 // bits)
        half = count // 2
        out = 0
        pos = 0
        for i in range(half):
            out |= ((u32(x) >> (i * bits)) & mask) << pos
            pos += bits
        for i in range(half):
            out |= ((u32(y) >> (i * bits)) & mask) << pos
            pos += bits
        return out & MASK32

    @staticmethod
    def _unpack_lane(x: int, opname: str) -> int:
        x = u32(x)
        if "lower" in opname:
            return x & 0xFFFF
        if "upper" in opname:
            return (x >> 16) & 0xFFFF
        m = re.search(r"sublanes_(\d+)_(\d+)$", opname)
        start = int(m.group(1)) if m else 0
        if "bf16" in opname or "hf16" in opname:
            # 16-bit sublanes (0..3 / 4..7 are 8-bit? hardware names use
            # element slots); use half-word selection for *_0_3 vs *_4_7.
            if "sublanes_4_7" in opname:
                return (x >> 16) & 0xFFFF
            return x & 0xFFFF
        if "_s16_" in opname:
            v = (x >> (start * 16)) & 0xFFFF
            return v | (0xFFFF0000 if v & 0x8000 else 0)
        if "_s8_" in opname or "_if8_" in opname:
            idx = start // 2
            v = (x >> (idx * 8)) & 0xFF
            return v | (0xFFFFFF00 if v & 0x80 else 0)
        if "_s4_" in opname:
            idx = start // 2
            v = (x >> (idx * 4)) & 0xF
            return v | (0xFFFFFFF0 if v & 0x8 else 0)
        if "_s2_" in opname:
            idx = start // 4
            v = (x >> (idx * 2)) & 0x3
            return v | (0xFFFFFFFC if v & 0x2 else 0)
        if "_s1_" in opname:
            idx = start // 8
            v = (x >> idx) & 0x1
            return v | (0xFFFFFFFE if v & 0x1 else 0)
        return x

    # --------------------------------------------------------- vector load ops
    def _vector_base(self, op: Any, vfc: bool) -> int:
        if not hasattr(op, "base_address"):
            return self._vs(0)
        sel = int(self._fld(op, "base_address"))
        if vfc:
            if sel == 0:
                return 0
            if 1 <= sel <= 4:
                return self._vs(sel - 1)
            return 0
        return self._vs(sel) if 0 <= sel <= 3 else 0

    def _vector_offset(self, op: Any, vfc: bool) -> int:
        if not hasattr(op, "offset"):
            return 0
        sel = int(self._fld(op, "offset"))
        if sel == 0:
            return 0
        if 1 <= sel <= 6:
            return self._imm(sel - 1)
        if vfc and sel == 7:
            return -1
        return 0

    def _vector_stride(self, op: Any, vfc: bool) -> int:
        sel = int(self._fld(op, "stride"))
        if vfc:
            table = {0: 1, 1: 0, 2: 2, 3: 4, 4: 8, 5: -1}
            if sel in table:
                return table[sel]
            if 6 <= sel <= 9:
                return self._vs(sel - 6)
            if 10 <= sel <= 15:
                return self._imm(sel - 10)
            return 0
        table = {0: 1, 11: -1, 12: 2, 13: 4, 14: 8, 15: 16}
        if sel in table:
            return table[sel]
        if 1 <= sel <= 4:
            return self._vs(sel - 1)
        if 5 <= sel <= 10:
            return self._imm(sel - 5)
        return 0

    def _lane_mask(self, op: Any, vfc: bool) -> int:
        if vfc:
            sel = int(self._fld(op, "mask", 16))
            if 0 <= sel <= 15:
                return self._vmread(sel)
            table = {16: (1 << self.lanes) - 1, 17: 0x7F, 18: 0x3F, 19: 0x1F,
                     20: 0x0F, 21: 0x07, 22: 0x03, 23: 0x01}
            return table.get(sel, 0)
        if hasattr(op, "sublane_mask"):
            return (1 << self.lanes) - 1
        if hasattr(op, "vmsk"):
            sel = int(self._fld(op, "vmsk"))
            if 0 <= sel <= 15:
                return self._vmread(sel)
            return sel
        return (1 << self.lanes) - 1

    def _index_lanes(self, op: Any) -> Optional[List[int]]:
        if hasattr(op, "index"):
            return list(self._vread(int(self._fld(op, "index"))))
        return None

    def _exec_vector_load(self, opname: str, op: Any, isa: str) -> None:
        vfc = (isa == "vfc")
        f = self._fld
        if opname.startswith("tile_spmem_") or opname.startswith("tile_") and "load" in opname:
            if vfc:
                self._exec_vfc_tile_load(opname, op)
                return
        if opname in ("read_iar_0", "read_iar_1"):
            idx = 0 if opname.endswith("_0") else 1
            self._vwrite(int(f(op, "dest_vreg")), list(self.iar[idx]))
            return
        if opname == "read_prng":
            self._vwrite(int(f(op, "dest_vreg")),
                         [self.rng.getrandbits(32) for _ in range(self.lanes)])
            return
        if opname == "generate_random_numbers":
            self._vwrite(int(f(op, "dest_vreg")),
                         [self.rng.getrandbits(32) for _ in range(self.lanes)])
            return
        if opname.startswith(("set_sync", "add_sync")):
            flag = self._vector_source(f(op, "sync_flag_number"))
            operand = self._operand(f(op, "operand"))
            st = self._sync_state(flag)
            if opname.startswith("add_sync"):
                st[0] = u32(int(st[0]) + operand)
            else:
                st[0] = operand
            if "done" in opname:
                st[1] = "inverted" not in opname
            return
        if opname in ("sync_equal", "sync_equal_yieldable", "sync_not_equal",
                      "sync_not_equal_yieldable", "sync_greater_than",
                      "sync_greater_than_yieldable", "sync_greater_equal",
                      "sync_greater_equal_yieldable", "sync_less_than",
                      "sync_less_than_yieldable", "sync_done", "sync_done_yieldable",
                      "sync_not_done", "sync_not_done_yieldable"):
            flag = self._vector_source(f(op, "sync_flag_number"))
            operand = self._operand(f(op, "operand")) if hasattr(op, "operand") else 0
            kind = opname.replace("_yieldable", "")
            kind = kind[len("sync_"):]
            kind = {"greater_than": "greater", "greater_equal": "greater_or_equal",
                    "less_than": "less"}.get(kind, kind)
            self._sync_require(flag, kind, operand)
            return
        if opname in ("atomic_remote_write", "atomic_remote_add",
                      "atomic_remote_write_set_done", "atomic_remote_add_set_done",
                      "atomic_remote_write_set_done_inverted",
                      "atomic_remote_add_set_done_inverted"):
            addr = self._operand(f(op, "destination_address"))
            val = self._operand(f(op, "operand"))
            old = self.memory.read_u32(addr)
            self.memory.write_u32(addr, u32(old + val if "add" in opname else val))
            if "set_done" in opname:
                st = self._sync_state(addr)
                st[1] = "inverted" not in opname
            return
        if opname.startswith("vmsk_"):
            self._exec_vxc_vmsk_op(opname, op)
            return
        if opname in ("read_sync", "read_sync_done", "read_sync_public_access"):
            flag = self._vector_source(f(op, "sync_flag_number"))
            st = self._sync_state(flag)
            self.last_sync_read = (int(st[0]), bool(st[1]), bool(st[2]))
            return
        if opname == "core_interrupt":
            self.fences.append((self.cycles, "core_interrupt:%d" % self._operand(f(op, "operand"))))
            return
        if opname == "delay_short_immediate":
            self.cycles += int(f(op, "delay_cycles"))
            return
        if opname == "vector_delay":
            self.cycles += self._operand(f(op, "operand"))
            return
        if opname == "set_tracemark":
            self.special["tracemark"] = self._operand(f(op, "operand"))
            return
        if opname == "trace":
            self.fences.append((self.cycles, "trace:%d:%d" % (
                int(f(op, "upper_operand_field")), self._operand(f(op, "operand")))))
            return
        if opname == "set_public_access":
            flag = self._vector_source(f(op, "sync_flag_number"))
            st = self._sync_state(flag)
            st[2] = bool(self._operand(f(op, "operand")))
            return

        # Memory loads.
        if opname.startswith("vector_load"):
            dest = int(f(op, "dest_vreg"))
            base = self._vector_base(op, vfc)
            offset = self._vector_offset(op, vfc)
            stride = self._vector_stride(op, vfc)
            mask = self._lane_mask(op, vfc)
            idx = self._index_lanes(op)
            shuffle = self._shuffle_perm(op) if "shuffled" in opname else None
            vals = list(self._vread(dest)) if hasattr(self, "_snap_vreg") else [0] * self.lanes
            for lane in range(self.lanes):
                if not ((mask >> lane) & 1):
                    continue
                eff_lane = lane
                if shuffle is not None:
                    eff_lane = shuffle[lane]
                addr = u32(base + offset + eff_lane * s32(stride) * 4)
                if idx is not None:
                    addr = u32(addr + idx[lane])
                vals[lane] = self.memory.read_u32(addr)
            self._vwrite(dest, vals)
            return
        raise UnsupportedInstruction(isa, "vector_load", opname)

    def _exec_vfc_tile_load(self, opname: str, op: Any) -> None:
        f = self._fld
        dest = int(f(op, "dest"))
        base = self._vector_base(op, True)
        offset = self._vector_offset(op, True)
        stride = self._vector_stride(op, True)
        mask = self._lane_mask(op, True)
        idx = list(self._vread(int(f(op, "index")))) if hasattr(op, "index") else None
        vals = list(self._vread(dest))
        for lane in range(self.lanes):
            if not ((mask >> lane) & 1):
                continue
            addr = u32(base + offset + lane * s32(stride) * 4
                       + (idx[lane] if idx else 0))
            vals[lane] = self.memory.read_u32(addr)
        self._vwrite(dest, vals)

    def _shuffle_perm(self, op: Any) -> Optional[List[int]]:
        if not hasattr(op, "shuffle"):
            return None
        sel = int(self._fld(op, "shuffle"))
        if sel >= 8:
            return list(reversed(range(self.lanes)))
        idx = (sel - 1) % max(1, self.lanes)
        if sel in (1, 2, 3, 4):
            return list(range(self.lanes))
        return [(i + idx) % self.lanes for i in range(self.lanes)]

    def _exec_vxc_vmsk_op(self, opname: str, op: Any) -> None:
        f = self._fld
        def resolve(sel: int) -> int:
            sel = int(sel)
            if 0 <= sel <= 15:
                return self._vmread(sel)
            if sel == 16:
                return (1 << self.lanes) - 1
            if 17 <= sel <= 23:
                return {17: 0x7F, 18: 0x3F, 19: 0x1F, 20: 0x0F,
                        21: 0x07, 22: 0x03, 23: 0x01}[sel]
            return 0
        dest = int(f(op, "destination"))
        if opname == "vmsk_move":
            v = resolve(f(op, "first_operand"))
        elif opname == "vmsk_negate":
            v = ~resolve(f(op, "first_operand"))
        else:
            a = resolve(f(op, "first_operand"))
            b = resolve(f(op, "second_operand"))
            if opname == "vmsk_and":
                v = a & b
            elif opname == "vmsk_or":
                v = a | b
            elif opname == "vmsk_xor":
                v = a ^ b
            elif opname == "vmsk_pack":
                v = (a & 0xFFFF) | ((b & 0xFFFF) << 16)
            else:
                raise UnsupportedInstruction("vxc", "vector_load", opname)
        self._vmwrite(dest, v)

    # -------------------------------------------------------- vector store ops
    def _exec_vector_store(self, opname: str, op: Any, isa: str) -> None:
        vfc = (isa == "vfc")
        f = self._fld
        if opname.startswith("tile_spmem_"):
            self._exec_vfc_tile_store(opname, op)
            return
        if opname in ("set_lane_iar_0", "set_lane_iar_1", "set_sublane_iar_0",
                      "set_sublane_iar_1", "set_raw_iar_0", "set_raw_iar_1"):
            idx = 0 if opname.endswith("_0") else 1
            self.iar[idx] = list(self._vread(int(f(op, "source_vreg"))))
            return
        if opname == "push_v2s":
            self.fifos["v2s"].append(list(self._vread(int(f(op, "source_vreg")))))
            return
        if opname == "set_prng":
            vec = list(self._vread(int(f(op, "source_vreg"))))
            self.prng_seed = vec[0] if vec else self.seed
            self.rng.seed(self.prng_seed)
            return
        if opname.startswith("vector_store"):
            src = int(f(op, "source_vreg"))
            vals = list(self._vread(src))
            base = self._vector_base(op, vfc)
            offset = self._vector_offset(op, vfc)
            stride = self._vector_stride(op, vfc)
            mask = self._lane_mask(op, vfc)
            if hasattr(op, "vmsk") and "masked" in opname:
                vm = int(f(op, "vmsk"))
                mask = self._vmread(vm) if 0 <= vm <= 15 else vm
            idx = self._index_lanes(op)
            shuffle = self._shuffle_perm(op) if "shuffled" in opname else None
            for lane in range(self.lanes):
                if not ((mask >> lane) & 1):
                    continue
                eff_lane = shuffle[lane] if shuffle is not None else lane
                addr = u32(base + offset + eff_lane * s32(stride) * 4)
                if idx is not None:
                    addr = u32(addr + idx[lane])
                self.memory.write_u32(addr, vals[lane])
            return
        raise UnsupportedInstruction(isa, "vector_store", opname)

    def _exec_vfc_tile_store(self, opname: str, op: Any) -> None:
        f = self._fld
        source = int(f(op, "source"))
        vals = list(self._vread(source))
        base = self._vector_base(op, True)
        offset = self._vector_offset(op, True)
        stride = self._vector_stride(op, True)
        mask = self._lane_mask(op, True)
        idx = list(self._vread(int(f(op, "index")))) if hasattr(op, "index") else None
        is_add = "store_add" in opname
        is_float = "float" in opname
        for lane in range(self.lanes):
            if not ((mask >> lane) & 1):
                continue
            addr = u32(base + offset + lane * s32(stride) * 4
                       + (idx[lane] if idx else 0))
            if is_add:
                old = self.memory.read_u32(addr)
                if is_float:
                    new = _bitsf(_f32(_fbits(old) + _fbits(vals[lane])))
                else:
                    new = u32(old + vals[lane])
                self.memory.write_u32(addr, new)
            else:
                self.memory.write_u32(addr, vals[lane])

    # ------------------------------------------------------- vector result ops
    def _exec_vector_result(self, opname: str, op: Any, isa: str) -> None:
        f = self._fld
        if opname == "pop_eup_result" or opname == "eup_result":
            dest_name = "dest" if hasattr(op, "dest") else "dest_one"
            val = self.fifos["eup"].popleft() if self.fifos["eup"] else 0
            if isinstance(val, (list, tuple)):
                val = val[0] if val else 0
            self._swrite(int(f(op, dest_name)), int(val))
            return
        if opname == "pop_mxu_result":
            val = self.fifos["mxu"].popleft() if self.fifos["mxu"] else 0
            self._swrite(int(f(op, "dest")), int(val))
            return
        if opname == "transpose_result":
            val = self.fifos["trf"].popleft() if self.fifos["trf"] else 0
            self._swrite(int(f(op, "dest")), int(val))
            return
        if opname == "pop_ccrf_result":
            val = self.fifos["ccrf"].popleft() if self.fifos["ccrf"] else 0
            self._swrite(int(f(op, "dest")), int(val))
            return
        if opname.startswith("pop_xrf_write_"):
            vals = self.fifos["xrf"].popleft() if self.fifos["xrf"] else [0] * self.lanes
            if not isinstance(vals, (list, tuple)):
                vals = [int(vals)] * self.lanes
            dest_one = int(f(op, "dest_one")) if hasattr(op, "dest_one") else -1
            dest_two = int(f(op, "dest_two")) if hasattr(op, "dest_two") else -1
            dest_vm = int(f(op, "dest_vm")) if hasattr(op, "dest_vm") else -1
            if dest_one >= 0:
                self._vwrite(dest_one, vals)
            if dest_two >= 0:
                self._vwrite(dest_two, list(vals))
            if dest_vm >= 0:
                mask = 0
                for i, v in enumerate(vals):
                    if u32(v):
                        mask |= 1 << (i % self.lanes)
                self._vmwrite(dest_vm, mask)
            return
        if opname == "vres_move":
            # The port selector names one of the vector read ports; the
            # corresponding register field carries the vreg index.
            dest = int(f(op, "dest_one"))
            port = int(f(op, "port"))
            candidates = [getattr(op, n, None) for n in
                          ("v0_y_vreg", "v0_x", "v1_y_vreg", "v1_x",
                           "v2_y_vreg", "v2_x")]
            src = int(f(op, "v0_x", 0))
            if hasattr(op, "v0_x") and port in (1, 2):
                src = int(f(op, "v0_x"))
            elif hasattr(op, "v0_y_vreg") and port == 0:
                src = int(f(op, "v0_y_vreg"))
            if 0 <= src < self.vreg_count:
                self._vwrite(dest, list(self._vread(src)))
            return
        raise UnsupportedInstruction(isa, "vector_result", opname)

    # ------------------------------------------------------ vector extended
    def _exec_vector_extended(self, opname: str, op: Any, isa: str) -> None:
        if opname == "noop":
            return
        if isa == "vfc":
            # A small fraction of TEC extended operations are representable
            # with a single source/destination port; the scan/sort/reduction
            # unit itself is intentionally not guessed.
            f = self._fld
            if opname in ("integer_add_scan", "integer_max_scan", "integer_min_scan"):
                src = self._extended_source(op)
                dst = int(f(op, "vst_source"))
                vals = list(self._vread(src)) if src is not None else [0] * self.lanes
                out = []
                acc = 0 if "add" in opname else None
                for v in vals:
                    sv = s32(v)
                    if "add" in opname:
                        acc = u32(acc + v)
                    elif "max" in opname:
                        acc = sv if acc is None else max(acc, sv)
                    elif "min" in opname:
                        acc = sv if acc is None else min(acc, sv)
                    out.append(u32(acc))
                self._vwrite(dst, out)
                return
        raise UnsupportedInstruction(
            isa, "vector_extended", opname,
            "MXU/XLU or scan/sort/reduction unit dataflow is not modelled")

    def _extended_source(self, op: Any) -> Optional[int]:
        f = self._fld
        port = int(f(op, "source_one", 2))
        mapping = {1: "v0_y_vreg", 2: "v0_x", 3: "v1_y_vreg", 4: "v1_x",
                   5: "v2_y_vreg", 6: "v2_x", 0: "vst_source"}
        name = mapping.get(port, "v0_x")
        return int(f(op, name)) if hasattr(op, name) else None

    # ------------------------------------------------------------------- DMA
    def _exec_dma(self, opname: str, op: Any, isa: str) -> None:
        f = self._fld
        if opname not in ("simple_dma", "single_strided_dma", "general_dma"):
            raise UnsupportedInstruction(isa, "dma", opname)
        length = u32(self._scalar_y(f(op, "dma_length")))
        src = u32(f(op, "dma_sreg_source_offset"))
        dst = u32(f(op, "dma_sreg_dest_offset"))
        if opname == "single_strided_dma":
            inner = max(0, int(f(op, "inner_vector_length")))
            elems = max(0, int(f(op, "elements_per_stride")))
            src_stride = int(f(op, "source_stride"))
            dst_stride = int(f(op, "destination_stride"))
            copied = 0
            for i in range(elems):
                chunk = self.memory.read_bytes(u32(src + i * src_stride), inner)
                self.memory.write_bytes(u32(dst + i * dst_stride), chunk)
                copied += len(chunk)
        else:
            chunk = self.memory.read_bytes(src, length)
            self.memory.write_bytes(dst, chunk)
            copied = len(chunk)
        flag = self._scalar_y(f(op, "dest_sync_flags"))
        if "dest_sync_flags" in [fd.name for fd in op.DESCRIPTOR.fields]:
            st = self._sync_state(flag)
            st[1] = True
        self.dma_ops.append({"op": opname, "src": src, "dst": dst,
                             "length": length, "bytes": copied, "flag": flag})

    def _exec_stream(self, opname: str, op: Any) -> None:
        self.stream_events.append({"op": opname, "cycle": self.cycles})

    # --------------------------------------------------------- program helpers
    def digest_words(self, regs: Sequence[int] = tuple(range(8))) -> List[bytes]:
        """Return one big-endian 32-byte digest per lane from vector registers."""
        out = []
        for lane in range(self.lanes):
            b = bytearray()
            for r in regs:
                b.extend(u32(self.vreg[r][lane]).to_bytes(4, "big"))
            out.append(bytes(b))
        return out

    def state_summary(self) -> Dict[str, Any]:
        return {
            "lanes": self.lanes,
            "cycles": self.cycles,
            "bundles": self.bundles_executed,
            "instructions": self.instructions_executed,
            "halted": self.halted,
            "sreg": list(self.sreg),
            "preg": list(self.preg),
            "vmsk": list(self.vmsk),
            "vreg": [list(r) for r in self.vreg],
        }


# ------------------------------------------------------------------ helpers
DEFAULT_CHALLENGE = (
    "9f3c1a7b24d5e8061c2b3a495867f0e1"
    "d2c3b4a5968778695a4b3c2d1e0f1a2b"
)
SHA_ASM = os.path.join(ASM_DIR, "sha256_vxc.s")


def run_vxc_asm(emulator: V5EEmulator, text: str) -> V5EEmulator:
    from vxcasm import VxcRuntime
    image = VxcRuntime().assemble(text)
    return emulator.run_vxc_image(image)


def run_vfc_asm(emulator: V5EEmulator, program: str, text: str) -> V5EEmulator:
    from vfcasm import VfcRuntime
    image = VfcRuntime(program=program).assemble(text)
    return emulator.run_vfc_image(program, image)


def run_sha256_vxc(text: Optional[str] = None, *, base_nonce: int = 0,
                   lanes: int = 8, challenge_hex: str = DEFAULT_CHALLENGE
                   ) -> List[bytes]:
    """Execute the checked-in/generated SHA-256 VXC kernel and return digests."""
    if text is None:
        with open(SHA_ASM, "r", encoding="utf-8") as fh:
            text = fh.read()
    emu = V5EEmulator(lanes=lanes)
    emu.vreg[31] = [u32(base_nonce)] * lanes
    run_vxc_asm(emu, text)
    return emu.digest_words()


def expected_sha256_digest(raw: bytes, nonce: int, use_le: bool) -> bytes:
    nb = u32(nonce).to_bytes(4, "little" if use_le else "big")
    return hashlib.sha256(raw + nb).digest()


def _selftest() -> int:
    """Smoke test memory, VXC SHA-256 and minimal VFC SCS/TAC/TEC execution."""
    # Sparse memory
    mem = SparseMemory()
    mem.write_u32(0x1000, 0xDEADBEEF)
    assert mem.read_u32(0x1000) == 0xDEADBEEF
    mem.write_bytes(0x1FFE, b"abcd")
    assert mem.read_bytes(0x1FFE, 4) == b"abcd"

    # Checked-in SHA-256 listing, one lane and 8 lanes.
    raw = bytes.fromhex(DEFAULT_CHALLENGE)
    use_le = raw[-1] >= 0x80
    for lanes in (1, 8):
        digs = run_sha256_vxc(lanes=lanes, base_nonce=0)
        for lane, got in enumerate(digs):
            want = expected_sha256_digest(raw, lane, use_le)
            if got != want:
                print("SHA-256 mismatch lane %d: %s != %s" %
                      (lane, got.hex(), want.hex()), file=sys.stderr)
                return 1
    print("VXC SHA-256 OK (1 and 8 lanes)")

    # Minimal VFC SCS/TAC/TEC halt + ALU tests.
    from vfcasm import VfcRuntime
    tests = [
        ("scs", "s0.integer_add dest=1 y=SCALAR_Y_ONE x=0\n"
                "s1.halt\n", "scs"),
        ("tac", "s0.integer_add dest=1 y=SCALAR_Y_ONE x=0\n"
                "s1.halt\n", "tac"),
        ("tec", "v0.vector_integer_add dest=1 x=0 y_src=SPARSECORE_VECTOR_Y_INT_ONE\n",
         "tec"),
    ]
    for program, src, _ in tests:
        rt = VfcRuntime(program=program)
        raw_bytes = rt.assemble(src)
        emu = V5EEmulator()
        emu.run_vfc_image(program, raw_bytes)
        if program in ("scs", "tac"):
            assert emu.sreg[1] == 1, (program, emu.sreg[1])
        else:
            assert emu.vreg[1] == [1] * emu.lanes, (program, emu.vreg[1])
    print("VFC SCS/TAC/TEC smoke OK")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="TPU v5e (Viperfish) VXC/VFC instruction emulator",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", action="store_true",
                    help="run memory/VXC SHA-256/VFC smoke tests")
    ap.add_argument("--isa", choices=("vxc", "vfc"), default="vxc")
    ap.add_argument("--program", choices=("scs", "tac", "tec"), default="scs",
                    help="VFC root bundle format (ignored for --isa vxc)")
    ap.add_argument("--run", metavar="FILE",
                    help="assemble and execute an assembly source file")
    ap.add_argument("--lanes", type=int, default=8)
    ap.add_argument("--base-nonce", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--sha256", action="store_true",
                    help="expect VXC kernel register contract v0..v7 digests and "
                         "verify against hashlib")
    ap.add_argument("--challenge", default=DEFAULT_CHALLENGE)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--skip-unsupported", action="store_true")
    ap.add_argument("--dump-state", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return _selftest()

    if not args.run:
        ap.print_help()
        return 2

    with open(args.run, "r", encoding="utf-8") as fh:
        text = fh.read()
    emu = V5EEmulator(lanes=args.lanes, trace=args.trace,
                      skip_unsupported=args.skip_unsupported)
    try:
        if args.isa == "vxc":
            if args.sha256:
                emu.vreg[31] = [u32(args.base_nonce)] * args.lanes
            run_vxc_asm(emu, text)
        else:
            run_vfc_asm(emu, args.program, text)
    except V5EError as exc:
        print("v5e emulator: %s" % exc, file=sys.stderr)
        return 1

    if args.isa == "vxc" and args.sha256:
        raw = bytes.fromhex(args.challenge)
        use_le = raw[-1] >= 0x80
        bad = 0
        for lane, got in enumerate(emu.digest_words()):
            want = expected_sha256_digest(raw, u32(args.base_nonce + lane), use_le)
            if got != want:
                bad += 1
                print("lane %d MISMATCH\n  got  %s\n  want %s" %
                      (lane, got.hex(), want.hex()))
        if bad:
            return 1
        print("sha256 OK: %d lanes, base nonce %#x, %s nonce, digest %s" % (
            args.lanes, args.base_nonce, "LE" if use_le else "BE",
            emu.digest_words()[0].hex()))
    if args.dump_state:
        print(json.dumps(emu.state_summary(), indent=2))
    else:
        print("executed %d bundles / %d instructions in %d cycles" % (
            emu.bundles_executed, emu.instructions_executed, emu.cycles))
        if emu.unsupported_ops:
            print("skipped unsupported: %d" % len(emu.unsupported_ops))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
