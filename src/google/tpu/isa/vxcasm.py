#!/usr/bin/env python3
"""vxcasm -- assembler for the 386-op Viperfish / vxc TensorCore ISA.

This assembler does not guess at Viperfish bit layouts.  It:

  1. loads the `asic_sw.deepsea.vxc.isa` protobuf descriptors extracted from
     the shipped `libtpu.so` (the checked-in `vxc_descriptors.pb`, or a fresh
     extraction with `pfdesc.py`);
  2. builds a real `TensorCoreProgram` protobuf;
  3. hands it to libtpu.so's own `TensorCoreProgram` parser and
     `tpu::EncodeProgram<EncoderVfTensorCore, TensorCoreProgram>`.

The resulting 64-byte records therefore come from the same encoder XLA's
runtime uses: byte 63 is 0x55, and every slot/operand bit position is the one
in libtpu 0.0.54 (the issue's 52-byte / magic-at-byte-0 layout is not used).

Syntax
------
One line is one 64-byte bundle; multiple slots in one bundle are separated by
`;`.  `{ ... }` groups several lines into one bundle, and `#` starts a comment:

    # scalar halt and a vector add in the same bundle
    s0.halt; va0.vector_integer_add dest=1 x=2 y_src=0 y_vreg=3

    # same thing, with auto-allocated free slots
    {                     # a multi-line bundle needs braces
        scalar_alu_0.halt
        vector_integer_add dest=1 x=2 y=3
        imm imm_0=0x12345678
    }

The slot prefix may be omitted when the opcode determines a slot family; the
assembler picks the first free slot that can encode that opcode (EUP ops
129..135 only fit vector ALU slot 3, scalar ops 77..82 only fit scalar slot 1,
and load ops 13..55 only fit vector load slot 2).  Explicit prefixes are:

    va0 va1 va2 va3      vector_alu_0 .. vector_alu_3
    ve0 ve1              vector_extended_0 .. 1
    vr0 vr1              vector_result_0 .. 1
    s0 s1                scalar_alu_0 .. 1 (inside bundle.scalar_alu)
    dma                  dma (mutually exclusive with scalar_alu)
    vl0 vl1 vl2          vector_load_0 .. 2
    vstore               vector_store
    imm                  immediates sideband (imm_0..imm_5)
    vscalar              vector_scalar sideband (vs0..vs3)

`imm imm_0=...` and `vscalar vs0=...` are sideband pseudo-instructions.
`imm.no_instructions` / `vscalar.no_instructions` set the sideband's explicit
oneof case.  `.raw <128 hex digits>` inserts a complete 64-byte bundle verbatim.

Operands are `field=value`, separated by whitespace or commas.  Values are
decimal/hex integers, enum constants (case-insensitive, full constant or the
part after the enum prefix), or true/false for bool fields.  Envelope fields
`predication` (alias `pred`), `predication_inversion` (alias `pred_inv`),
`latency`, and `bit_width` are accepted on every instruction-bearing slot.
For vector ALU ops, `y=3` is shorthand for `y_src=VECTOR_Y_VREG,y_vreg=3`.

Examples:
    vxcasm.py program.s -o program.bin
    vxcasm.py --list-ops
    vxcasm.py --selftest

MIT, same license as the rest of anubis-solver.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from pf_proto import load as load_descriptors, cls as descriptor_class

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIB = os.environ.get(
    "LIBTPU",
    os.path.join(HERE, "../../../../../.venv/lib/python3.13/site-packages/libtpu/libtpu.so"),
)
DEFAULT_DESCRIPTORS = os.path.join(HERE, "vxc_descriptors.pb")
BUNDLE_BYTES = 64

PROGRAM_MESSAGE = "asic_sw.deepsea.vxc.isa.TensorCoreProgram"
BUNDLE_MESSAGE = "asic_sw.deepsea.vxc.isa.TensorCoreBundle"
SCALAR_SUB_MESSAGE = "asic_sw.deepsea.vxc.isa.ScalarSubBundle"

# Addresses are libtpu-0.0.54 RVAs.  `resolve_addresses` has an nm-based
# fallback for another unstripped wheel with the same symbols.
_ADDRS_0_0_54 = {
    "program_ctor": 0x129D3600,
    "parse_from_array": 0x1402E7F0,
    "encode_program": 0x12682590,
    "decode_program": 0x126831C0,
}
_MANGLED_SYMBOLS = {
    "program_ctor": "_ZN7asic_sw7deepsea3vxc3isa17TensorCoreProgramC1EPN6proto25ArenaE",
    "parse_from_array": "_ZN6proto211MessageLite14ParseFromArrayEPKvi",
    "encode_program": (
        "_ZN3tpu13EncodeProgramIN9viperfish3isa19EncoderVfTensorCoreE"
        "N7asic_sw7deepsea3vxc3isa17TensorCoreProgramEEEN4absl8StatusOrINS_"
        "21TpuTypedHostDmaBufferIhLi32EEEEERKT0_"
    ),
    "decode_program": (
        "_ZN3tpu13DecodeProgramIN7asic_sw7deepsea3vxc3isa17TensorCoreProgramE"
        "N9viperfish3isa19DecoderVfTensorCoreEEEN4absl8StatusOrIT_EENS9_4SpanIKhE"
    ),
}

# Bundle field layout from tensorcore_bundle.proto (field number, proto name).
BUNDLE_FIELDS = {
    1: "vector_alu_0",
    2: "vector_alu_1",
    3: "vector_alu_2",
    4: "vector_alu_3",
    5: "vector_extended_0",
    6: "vector_extended_1",
    7: "vector_result_0",
    8: "vector_result_1",
    9: "scalar_alu",
    10: "dma",
    11: "vector_load_0",
    12: "vector_load_1",
    13: "vector_load_2",
    14: "vector_store",
    15: "immediates",
    16: "vector_scalar",
}

# slot id -> (bundle field name, scalar subfield or None, instruction slot kind)
SLOT_INFO = {
    "va0": ("vector_alu_0", None, "TensorCoreVectorAlu"),
    "va1": ("vector_alu_1", None, "TensorCoreVectorAlu"),
    "va2": ("vector_alu_2", None, "TensorCoreVectorAlu"),
    "va3": ("vector_alu_3", None, "TensorCoreVectorAlu"),
    "ve0": ("vector_extended_0", None, "TensorCoreVectorExtended"),
    "ve1": ("vector_extended_1", None, "TensorCoreVectorExtended"),
    "vr0": ("vector_result_0", None, "TensorCoreVectorResult"),
    "vr1": ("vector_result_1", None, "TensorCoreVectorResult"),
    "s0": ("scalar_alu", "scalar_alu_0", "TensorCoreScalarAlu"),
    "s1": ("scalar_alu", "scalar_alu_1", "TensorCoreScalarAlu"),
    "dma": ("dma", None, "TensorCoreDma"),
    "vl0": ("vector_load_0", None, "TensorCoreVectorLoad"),
    "vl1": ("vector_load_1", None, "TensorCoreVectorLoad"),
    "vl2": ("vector_load_2", None, "TensorCoreVectorLoad"),
    "vstore": ("vector_store", None, "TensorCoreVectorStore"),
    "imm": ("immediates", None, "TensorCoreImmediates"),
    "vscalar": ("vector_scalar", None, "TensorCoreVectorScalar"),
}

# Human-friendly slot names accepted before '.'.
_SLOT_PREFIXES = {
    # vector ALU
    "va0": "va0", "v0": "va0", "alu0": "va0", "vector_alu_0": "va0", "vectoralu0": "va0",
    "va1": "va1", "v1": "va1", "alu1": "va1", "vector_alu_1": "va1", "vectoralu1": "va1",
    "va2": "va2", "v2": "va2", "alu2": "va2", "vector_alu_2": "va2", "vectoralu2": "va2",
    "va3": "va3", "v3": "va3", "alu3": "va3", "vector_alu_3": "va3", "vectoralu3": "va3",
    # vector extended
    "ve0": "ve0", "ext0": "ve0", "vx0": "ve0", "vector_extended_0": "ve0", "vext0": "ve0",
    "ve1": "ve1", "ext1": "ve1", "vx1": "ve1", "vector_extended_1": "ve1", "vext1": "ve1",
    # vector result
    "vr0": "vr0", "res0": "vr0", "result0": "vr0", "vector_result_0": "vr0",
    "vr1": "vr1", "res1": "vr1", "result1": "vr1", "vector_result_1": "vr1",
    # scalar ALU
    "s0": "s0", "sc0": "s0", "scalar0": "s0", "scalar_alu_0": "s0", "scalaralu0": "s0",
    "s1": "s1", "sc1": "s1", "scalar1": "s1", "scalar_alu_1": "s1", "scalaralu1": "s1",
    # DMA
    "dma": "dma", "vector_dma": "dma",
    # vector load
    "vl0": "vl0", "ld0": "vl0", "load0": "vl0", "vector_load_0": "vl0", "vload0": "vl0",
    "vl1": "vl1", "ld1": "vl1", "load1": "vl1", "vector_load_1": "vl1", "vload1": "vl1",
    "vl2": "vl2", "ld2": "vl2", "load2": "vl2", "vector_load_2": "vl2", "vload2": "vl2",
    # vector store
    "vstore": "vstore", "vst": "vstore", "st": "vstore", "store": "vstore",
    "vector_store": "vstore",
    # sidebands
    "imm": "imm", "imms": "imm", "immediates": "imm", "immediate": "imm",
    "vscalar": "vscalar", "vsc": "vscalar", "vector_scalar": "vscalar",
    "vs_sideband": "vscalar",
}

_SLOT_ORDER = {
    "va0": 0, "va1": 1, "va2": 2, "va3": 3,
    "ve0": 4, "ve1": 5, "vr0": 6, "vr1": 7,
    "s0": 8, "s1": 9, "dma": 10,
    "vl0": 11, "vl1": 12, "vl2": 13, "vstore": 14,
    "imm": 15, "vscalar": 16,
}

# Slot encoder opcode limitations.  An unsupported case reaches libtpu's
# fatal default switch, so reject it before calling the native encoder.
def slot_accepts_opcode(slot: str, opcode: int) -> bool:
    if slot in ("va0", "va1", "va2"):
        return 5 <= opcode <= 128
    if slot == "va3":
        return 5 <= opcode <= 135
    if slot == "s0":
        return 6 <= opcode <= 76
    if slot == "s1":
        return 6 <= opcode <= 82
    if slot in ("ve0", "ve1"):
        return 5 <= opcode <= 102
    if slot in ("vr0", "vr1"):
        return 5 <= opcode <= 8
    if slot == "dma":
        return 6 <= opcode <= 8
    if slot in ("vl0", "vl1"):
        return 5 <= opcode <= 12
    if slot == "vl2":
        return 5 <= opcode <= 55
    if slot == "vstore":
        return 5 <= opcode <= 24
    if slot in ("imm", "vscalar"):
        return opcode in (8, 10)
    return False


_SLOT_FAMILY_CANDIDATES = {
    "TensorCoreVectorAlu": ("va0", "va1", "va2", "va3"),
    "TensorCoreVectorExtended": ("ve0", "ve1"),
    "TensorCoreVectorResult": ("vr0", "vr1"),
    "TensorCoreScalarAlu": ("s0", "s1"),
    "TensorCoreDma": ("dma",),
    "TensorCoreVectorLoad": ("vl0", "vl1", "vl2"),
    "TensorCoreVectorStore": ("vstore",),
    "TensorCoreImmediates": ("imm",),
    "TensorCoreVectorScalar": ("vscalar",),
}

# Envelope metadata fields allowed in assembly, plus their aliases.
_ENVELOPE_ALIASES = {
    "pred": "predication",
    "pred_inv": "predication_inversion",
}


class VxcAsmError(Exception):
    """Assembly error with optional source line and text."""

    def __init__(self, message: str, line: Optional[int] = None, text: Optional[str] = None):
        self.message = message
        self.line = line
        self.text = text
        if line is not None:
            loc = "line %d: " % line
            if text:
                loc += "%s: " % text.strip()
            super().__init__(loc + message)
        else:
            super().__init__(message)


class VxcRuntimeError(RuntimeError):
    pass


@dataclass
class FieldDef:
    name: str
    number: int
    type: str                    # scalar kind: uint32, bool, enum
    enum_name: Optional[str] = None
    enum_values: Optional[Dict[str, int]] = None
    enum_by_value: Optional[Dict[int, str]] = None
    description: str = ""


@dataclass
class OpDef:
    slot_kind: str               # TensorCoreVectorAlu, ...
    opcode: int                  # oneof field number == canonical case number
    name: str                    # proto oneof field name
    type_name: str
    fields: List[FieldDef]


def _find_lib_base(path: str) -> int:
    real = os.path.realpath(path)
    with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and real in line and parts[2] == "00000000":
                return int(parts[0].split("-")[0], 16)
    raise VxcRuntimeError("libtpu load base not found in /proc/self/maps for %s" % path)


def _detect_version() -> str:
    try:
        from importlib.metadata import version
        return version("libtpu")
    except Exception:
        return "0.0.54"


def _nm_addresses(lib_path: str) -> Dict[str, int]:
    """Resolve our four symbols from an unstripped ELF via nm (fallback)."""
    try:
        out = subprocess.check_output(
            ["nm", "--defined-only", lib_path], text=True, errors="replace", timeout=120
        )
    except Exception as exc:
        raise VxcRuntimeError("unknown libtpu version and nm symbol lookup failed: %s" % exc)
    found: Dict[str, int] = {}
    wanted = {v: k for k, v in _MANGLED_SYMBOLS.items()}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        addr, _, name = parts
        key = wanted.get(name)
        if key is not None and key not in found:
            try:
                found[key] = int(addr, 16)
            except ValueError:
                pass
        if len(found) == len(wanted):
            break
    missing = sorted(set(wanted.values()) - set(found))
    if missing:
        raise VxcRuntimeError(
            "could not resolve vxc symbols from %s: %s" % (lib_path, ", ".join(missing))
        )
    return found


def resolve_addresses(lib_path: str, version: str) -> Dict[str, int]:
    if version == "0.0.54":
        return dict(_ADDRS_0_0_54)
    # Also allow explicit overrides (useful for a newly extracted wheel).
    addrs = {}
    for key in _ADDRS_0_0_54:
        env = os.environ.get("VXC_ADDR_" + key.upper())
        if env:
            addrs[key] = int(env, 0)
    if len(addrs) == len(_ADDRS_0_0_54):
        return addrs
    return _nm_addresses(lib_path)


def _enum_info(field) -> Tuple[Optional[str], Optional[Dict[str, int]], Optional[Dict[int, str]]]:
    if field.enum_type is None:
        return None, None, None
    enum = field.enum_type
    by_name: Dict[str, int] = {}
    by_value: Dict[int, str] = {}
    prefix = enum.name.upper() + "_"
    for value in enum.values:
        full = value.name.upper()
        by_name[full] = value.number
        by_value.setdefault(value.number, full)
        if full.startswith(prefix):
            by_name.setdefault(full[len(prefix):], value.number)
        if enum.name == "VectorY" and full.startswith("VECTOR_Y_"):
            by_name.setdefault(full[len("VECTOR_Y_"):], value.number)
        if enum.name == "ScalarY":
            # SREG0..SREG31 are already the friendly names, but allow both cases.
            by_name.setdefault(full, value.number)
    # Common assembly shorthands for predicates.
    if enum.name == "Predication":
        by_name.setdefault("ALWAYS", 14)
        by_name.setdefault("NEVER", 15)
        for i in range(14):
            by_name.setdefault("P%d" % i, i)
            by_name.setdefault("PREG%d" % i, i)
    if enum.name == "PredicationOr":
        by_name.setdefault("ALWAYS", 14)
        by_name.setdefault("NEVER", 15)
    return enum.full_name, by_name, by_value


def _field_kind(field) -> Tuple[str, Optional[str], Optional[Dict[str, int]], Optional[Dict[int, str]]]:
    if field.enum_type is not None:
        ename, names, by_value = _enum_info(field)
        return "enum", ename, names, by_value
    # FieldDescriptor.TYPE_BOOL == 8, TYPE_UINT32 == 13; other integer types
    # are accepted as uint32 for tolerant proto handling.
    if field.type == 8:
        return "bool", None, None, None
    return "uint32", None, None, None


class VxcRuntime:
    """Python-proto -> libtpu native encoder bridge."""

    def __init__(self, lib_path: Optional[str] = None, descriptor_path: Optional[str] = None,
                 version: Optional[str] = None):
        self.lib_path = os.path.realpath(lib_path or DEFAULT_LIB)
        self.descriptor_path = descriptor_path or DEFAULT_DESCRIPTORS
        if not os.path.exists(self.lib_path):
            raise VxcRuntimeError("libtpu not found: %s" % self.lib_path)
        if not os.path.exists(self.descriptor_path):
            raise VxcRuntimeError(
                "vxc descriptors not found: %s (extract with pfdesc.py)" % self.descriptor_path
            )
        self.version = version or _detect_version()
        self._cdll = ctypes.CDLL(self.lib_path, mode=ctypes.RTLD_LOCAL)
        self.base = _find_lib_base(self.lib_path)
        self.addrs = resolve_addresses(self.lib_path, self.version)
        self.pool = load_descriptors(self.descriptor_path)
        self.Program = descriptor_class(self.pool, PROGRAM_MESSAGE)
        self.Bundle = descriptor_class(self.pool, BUNDLE_MESSAGE)
        self.ScalarSubBundle = descriptor_class(self.pool, SCALAR_SUB_MESSAGE)
        self._build_schema()
        # ctypes prototypes
        self._program_ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
            self.base + self.addrs["program_ctor"]
        )
        self._parse_from_array = ctypes.CFUNCTYPE(
            ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int
        )(self.base + self.addrs["parse_from_array"])
        self._encode_program = ctypes.CFUNCTYPE(
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        )(self.base + self.addrs["encode_program"])

    # ---- schema extraction from descriptors ---------------------------------
    def _build_schema(self) -> None:
        bundle_desc = self.pool.FindMessageTypeByName(BUNDLE_MESSAGE)
        slot_descs = {}
        for f in bundle_desc.fields:
            if f.message_type is None:
                continue
            name = f.message_type.full_name
            if name.endswith("ScalarSubBundle"):
                for sf in f.message_type.fields:
                    if sf.message_type is not None:
                        slot_descs[sf.message_type.name] = sf.message_type
            else:
                slot_descs[f.message_type.name] = f.message_type
        self.slot_descs = slot_descs
        self.slot_fields = {}
        self.op_defs: List[OpDef] = []
        self.op_by_name: Dict[str, List[OpDef]] = {}
        for slot_short, desc in slot_descs.items():
            # all non-oneof, non-repeated scalar fields are envelope fields;
            # repeated resource_usage is metadata we do not expose inline.
            env = {}
            for f in desc.fields:
                if f.label == 3:  # LABEL_REPEATED
                    continue
                if f.containing_oneof is not None:
                    continue
                env[f.name] = f
            self.slot_fields[slot_short] = env
            inst_oneof = None
            for oneof in desc.oneofs:
                if oneof.name == "inst":
                    inst_oneof = oneof
                    break
            if inst_oneof is None:
                continue
            for f in inst_oneof.fields:
                fields: List[FieldDef] = []
                if f.message_type is not None:
                    for pf in f.message_type.fields:
                        kind, ename, enames, by_value = _field_kind(pf)
                        if kind in ("uint32", "bool", "enum"):
                            fields.append(FieldDef(
                                name=pf.name, number=pf.number, type=kind,
                                enum_name=ename, enum_values=enames,
                                enum_by_value=by_value,
                            ))
                od = OpDef(
                    slot_kind=desc.name, opcode=f.number, name=f.name,
                    type_name=f.message_type.name if f.message_type else "",
                    fields=fields,
                )
                self.op_defs.append(od)
                self.op_by_name.setdefault(od.name, []).append(od)
        self.op_defs.sort(key=lambda o: (o.slot_kind, o.opcode))
        self.op_by_slot: Dict[str, List[OpDef]] = {}
        for od in self.op_defs:
            self.op_by_slot.setdefault(od.slot_kind, []).append(od)
        # enum field lookup for every slot kind (including sidebands)
        self.all_field_defs: Dict[str, Dict[str, FieldDef]] = {}
        for slot_kind, desc in slot_descs.items():
            fd = {}
            for f in desc.fields:
                if f.label == 3 or f.containing_oneof is not None:
                    continue
                kind, ename, enames, by_value = _field_kind(f)
                if kind in ("uint32", "bool", "enum"):
                    fd[f.name] = FieldDef(f.name, f.number, kind, ename, enames, by_value)
            self.all_field_defs[desc.name] = fd

    # ---- value parsing -------------------------------------------------------
    @staticmethod
    def parse_int(text: str, what: str = "value") -> int:
        try:
            return int(text, 0)
        except ValueError:
            try:
                return int(text, 10)
            except ValueError:
                raise VxcAsmError("invalid integer for %s: %r" % (what, text))

    @staticmethod
    def parse_bool(text: str, what: str = "value") -> bool:
        s = text.strip().lower()
        if s in ("1", "true", "t", "yes", "y", "on"):
            return True
        if s in ("0", "false", "f", "no", "n", "off"):
            return False
        raise VxcAsmError("invalid bool for %s: %r" % (what, text))

    def parse_field_value(self, fdef: FieldDef, text: str):
        what = fdef.name
        if fdef.type == "bool":
            return self.parse_bool(text, what)
        if fdef.type == "uint32":
            val = self.parse_int(text, what)
            if val < 0 or val > 0xFFFFFFFF:
                raise VxcAsmError("%s out of uint32 range: %s" % (what, text))
            return val
        if fdef.type == "enum":
            s = text.strip()
            # numeric enum value?
            try:
                val = int(s, 0)
            except ValueError:
                val = None
            names = fdef.enum_values or {}
            if val is None:
                key = s.upper()
                if key in names:
                    return names[key]
                # allow lower-case symbolic spellings too (already uppercased)
                raise VxcAsmError(
                    "unknown %s value %r (try %s)" % (
                        fdef.enum_name or what, text,
                        ", ".join(sorted(list(names.keys()))[:8]) + (" ..." if len(names) > 8 else ""))
                )
            if names and val not in (fdef.enum_by_value or {}):
                raise VxcAsmError(
                    "invalid %s enum value %d for %s" % (fdef.enum_name or "enum", val, what)
                )
            return val
        raise VxcAsmError("unsupported field type %s" % fdef.type)

    # ---- encoding ------------------------------------------------------------
    @staticmethod
    def _decode_absl_status(status_ptr: int) -> str:
        if not status_ptr:
            return "unknown error"
        try:
            code = ctypes.c_uint32.from_address(status_ptr).value
            msg_ptr = ctypes.c_uint64.from_address(status_ptr + 8).value
            msg_len = ctypes.c_uint64.from_address(status_ptr + 0x10).value
            msg = ctypes.string_at(msg_ptr, msg_len).decode("utf-8", "replace") if msg_ptr else ""
            return "absl code=%d %s" % (code, msg)
        except Exception:
            return "status=%#x (message unreadable)" % status_ptr

    def encode_bundle(self, bundle) -> bytes:
        """Encode one TensorCoreBundle proto through libtpu's EncodeProgram."""
        return self.encode_program_bundles([bundle])

    def encode_program_bundles(self, bundles: Sequence) -> bytes:
        """Encode a non-empty sequence of TensorCoreBundle protos as 64-byte records."""
        if not bundles:
            return b""
        prog = self.Program()
        for b in bundles:
            prog.bundles.add().CopyFrom(b)
        raw = prog.SerializeToString()
        pbuf = (ctypes.c_ubyte * 0x400)()
        self._program_ctor(pbuf, None)
        data = ctypes.create_string_buffer(raw, len(raw))
        if not self._parse_from_array(pbuf, data, len(raw)):
            raise VxcRuntimeError("native TensorCoreProgram ParseFromArray failed")
        sret = (ctypes.c_ubyte * 0x40)()
        self._encode_program(sret, pbuf)
        status = struct.unpack_from("<Q", bytes(sret), 0)[0]
        if status != 1:
            raise VxcRuntimeError(
                "libtpu vxc EncodeProgram failed: %s" % self._decode_absl_status(status)
            )
        ptr, size = struct.unpack_from("<QQ", bytes(sret), 8)
        out = ctypes.string_at(ptr, size)
        if len(out) != len(bundles) * BUNDLE_BYTES:
            raise VxcRuntimeError(
                "libtpu encoded %d bytes for %d bundles (expected %d)" %
                (len(out), len(bundles), len(bundles) * BUNDLE_BYTES)
            )
        return out

    # ---- instruction parsing / bundle construction ---------------------------
    @staticmethod
    def _strip_comment(line: str) -> str:
        # No string literals exist in this assembly language, so # and // are
        # safe comment starts anywhere.
        out = line
        for marker in ("#", "//"):
            idx = out.find(marker)
            if idx >= 0:
                out = out[:idx]
        return out

    def _lookup_op(self, token: str, line: int, text: str) -> Tuple[Optional[str], OpDef]:
        """Return (explicit slot id or None, OpDef)."""
        explicit = None
        opname = token
        # Slot prefix uses '.' or ':' (e.g. va0.vector_integer_add).
        for sep in (".", ":"):
            if sep in token:
                pre, post = token.split(sep, 1)
                sid = _SLOT_PREFIXES.get(pre.lower())
                if sid is None:
                    raise VxcAsmError("unknown slot prefix %r" % pre, line, text)
                explicit = sid
                opname = post
                break
        cands = self.op_by_name.get(opname)
        if not cands:
            # case-insensitive opcode names are convenient in assembly
            low = opname.lower()
            cands = []
            for name, defs in self.op_by_name.items():
                if name.lower() == low:
                    cands.extend(defs)
        if not cands:
            # give a helpful "did you mean" for a typo in a long proto name
            import difflib
            close = difflib.get_close_matches(opname, list(self.op_by_name.keys()), n=3, cutoff=0.55)
            hint = (" (did you mean %s?)" % ", ".join(close)) if close else ""
            raise VxcAsmError("unknown vxc opcode %r%s" % (opname, hint), line, text)
        if explicit is not None:
            # slot family match
            kind = SLOT_INFO[explicit][2]
            matches = [c for c in cands if c.slot_kind == kind]
            if not matches:
                raise VxcAsmError(
                    "opcode %r belongs to %s, not slot %s" % (
                        opname, cands[0].slot_kind, explicit), line, text)
            od = matches[0]
            if not slot_accepts_opcode(explicit, od.opcode):
                raise VxcAsmError(
                    "opcode %s (%d) is not supported by slot %s" % (od.name, od.opcode, explicit),
                    line, text)
            return explicit, od
        if len(cands) > 1:
            slots = ", ".join(c.slot_kind for c in cands)
            raise VxcAsmError(
                "opcode %r is ambiguous (%s); add a slot prefix" % (opname, slots), line, text)
        return None, cands[0]

    def _slot_message(self, bundle, sid: str, line: int, text: str):
        bfield, subfield, _ = SLOT_INFO[sid]
        # oneof enforcement: scalar_alu and dma are mutually exclusive
        if bfield in ("scalar_alu", "dma"):
            other = "dma" if bfield == "scalar_alu" else "scalar_alu"
            try:
                if bundle.HasField(other):
                    raise VxcAsmError(
                        "bundle already has %s; %s is mutually exclusive with it" % (other, bfield),
                        line, text)
            except ValueError:
                pass
        msg = getattr(bundle, bfield)
        if subfield:
            msg = getattr(msg, subfield)
        return msg

    def _slot_occupied(self, bundle, sid: str) -> bool:
        bfield, subfield, _ = SLOT_INFO[sid]
        if not bundle.HasField(bfield):
            return False
        if subfield:
            return getattr(bundle, bfield).HasField(subfield)
        return True

    def _choose_slot(self, bundle, od: OpDef, line: int, text: str) -> str:
        cands = _SLOT_FAMILY_CANDIDATES[od.slot_kind]
        for sid in cands:
            if not slot_accepts_opcode(sid, od.opcode):
                continue
            if not self._slot_occupied(bundle, sid):
                # scalar/dma oneof conflict
                if sid in ("s0", "s1") and bundle.HasField("dma"):
                    continue
                if sid == "dma" and bundle.HasField("scalar_alu"):
                    continue
                return sid
        supported = [s for s in cands if slot_accepts_opcode(s, od.opcode)]
        if not supported:
            raise VxcAsmError(
                "opcode %s (%d) has no encoder slot in %s" % (od.name, od.opcode, od.slot_kind),
                line, text)
        raise VxcAsmError(
            "no free %s slot for %s (tried %s)" % (
                od.slot_kind, od.name, ", ".join(supported)), line, text)

    def _apply_fields(self, target, fdefs: Dict[str, FieldDef], assignments: List[Tuple[str, str]],
                      line: int, text: str, vector_y: bool = False,
                      allowed_extra: Optional[Dict[str, FieldDef]] = None) -> None:
        if allowed_extra:
            fdefs = dict(fdefs)
            fdefs.update(allowed_extra)
        assignments = [(k, v) for k, v in assignments]
        # expand the y=<vreg> convenience before applying fields
        if vector_y and "y" in [k for k, _ in assignments]:
            if any(k in ("y_src", "y_vreg") for k, _ in assignments):
                raise VxcAsmError("use either y=... or y_src=/y_vreg=, not both", line, text)
            vals = [v for k, v in assignments if k == "y"]
            if len(vals) != 1:
                raise VxcAsmError("y specified more than once", line, text)
            y_text = vals[0]
            ysrc_def = fdefs.get("y_src")
            yvreg_def = fdefs.get("y_vreg")
            if ysrc_def is None or yvreg_def is None:
                raise VxcAsmError("this opcode has no y operand", line, text)
            # Numeric y is a vector register when it looks like an integer;
            # symbolic y names select a VectorY constant.
            try:
                n = int(y_text, 0)
                is_int = True
            except ValueError:
                is_int = False
            if is_int:
                ysrc = self.parse_field_value(ysrc_def, "VECTOR_Y_VREG")
                yvreg = self.parse_field_value(yvreg_def, y_text)
            else:
                ysrc = self.parse_field_value(ysrc_def, y_text)
                yvreg = 0
            assignments = [(k, v) for k, v in assignments if k != "y"]
            setattr(target, "y_src", ysrc)
            setattr(target, "y_vreg", yvreg)

        for key, val in assignments:
            key = _ENVELOPE_ALIASES.get(key, key)
            if key not in fdefs:
                raise VxcAsmError(
                    "unknown field %r for %s" % (key, target.DESCRIPTOR.name), line, text)
            fdef = fdefs[key]
            parsed = self.parse_field_value(fdef, val)
            try:
                setattr(target, key, parsed)
            except Exception as exc:
                raise VxcAsmError("cannot set %s=%r: %s" % (key, val, exc), line, text)

    @staticmethod
    def _tok_assignments(tokens: Sequence[str], line: int, text: str) -> List[Tuple[str, str]]:
        assignments: List[Tuple[str, str]] = []
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                key = key.strip()
                val = val.strip()
                if not key or not val:
                    raise VxcAsmError("bad field assignment %r" % tok, line, text)
                assignments.append((key, val))
            else:
                raise VxcAsmError("expected field=value, got %r" % tok, line, text)
        return assignments

    def _parse_instruction(self, bundle, segment: str, line: int, source_line: str) -> None:
        # split on whitespace and commas, but keep '=' tokens together even
        # when the user writes spaces around '='.
        s = re.sub(r"\s*=\s*", "=", segment.strip())
        toks = [t for t in re.split(r"[\s,]+", s) if t]
        if not toks:
            return
        head = toks[0]
        rest = toks[1:]
        # s0/s1 in a prefix? e.g. s0.halt handled by lookup.
        low_head = head.lower()
        if low_head in ("imm", "immediates", "immediate", "imms", "vscalar", "vector_scalar", "vsc"):
            # sideband pseudo-instruction: set imm_0.. / vs0.. fields directly
            sid = _SLOT_PREFIXES[low_head]
            if self._slot_occupied(bundle, sid):
                raise VxcAsmError("slot %s is already used in this bundle" % sid, line, source_line)
            msg = self._slot_message(bundle, sid, line, source_line)
            empty = (not rest)
            fdefs = self.all_field_defs[SLOT_INFO[sid][2]]
            assignments = self._tok_assignments(rest, line, source_line)
            self._apply_fields(msg, fdefs, assignments, line, source_line)
            # latency/bit_width are already in fdefs; predication does not
            # exist on sidebands and is rejected naturally.
            if empty:
                # accessing the field already creates the sideband message; this
                # is a valid empty/zero-register sideband.
                pass
            return
        if low_head.startswith(".raw"):
            raise VxcAsmError(".raw is a whole-bundle directive, not an instruction", line, source_line)
        explicit, od = self._lookup_op(head, line, source_line)
        sid = explicit if explicit is not None else self._choose_slot(bundle, od, line, source_line)
        if self._slot_occupied(bundle, sid):
            raise VxcAsmError("slot %s is already used in this bundle" % sid, line, source_line)
        msg = self._slot_message(bundle, sid, line, source_line)
        # default predication in the vxc descriptors is 14 (ALWAYS).  Set it
        # explicitly so the message is self-contained in every protobuf mode.
        if "predication" in self.slot_fields[od.slot_kind] and "predication" not in [
            _ENVELOPE_ALIASES.get(k, k) for k, _ in self._tok_assignments(rest, line, source_line)
        ]:
            msg.predication = 14
        opmsg = getattr(msg, od.name)
        # Accessing a message field does not set the oneof case when the
        # instruction has no operands (halt, branch_absolute, ...); mark it
        # present explicitly so the native encoder sees the opcode.
        opmsg.SetInParent()
        op_fdefs = {f.name: f for f in od.fields}
        # Envelope fields are allowed alongside instruction operands.
        env_fdefs = self.all_field_defs[od.slot_kind]
        assignments = self._tok_assignments(rest, line, source_line)
        # split between op fields and envelope fields
        op_assign = []
        env_assign = []
        for key, val in assignments:
            canon = _ENVELOPE_ALIASES.get(key, key)
            if key == "y" and od.slot_kind == "TensorCoreVectorAlu":
                op_assign.append((key, val))
            elif key in op_fdefs:
                op_assign.append((key, val))
            elif canon in env_fdefs:
                env_assign.append((key, val))
            else:
                # let _apply_fields produce the field-specific error; use
                # op_fdefs first so unknown operand messages name the op.
                op_assign.append((key, val))
        vector_y = od.slot_kind == "TensorCoreVectorAlu" and "y_src" in op_fdefs and "y_vreg" in op_fdefs
        self._apply_fields(opmsg, op_fdefs, op_assign, line, source_line, vector_y=vector_y)
        if env_assign:
            self._apply_fields(msg, env_fdefs, env_assign, line, source_line)

    def _parse_raw(self, text: str, line: int) -> bytes:
        rest = text[len(".raw"):].strip()
        hexstr = re.sub(r"[\s,_]", "", rest)
        if len(hexstr) != BUNDLE_BYTES * 2:
            raise VxcAsmError(
                ".raw needs exactly %d hex digits (one 64-byte bundle), got %d" %
                (BUNDLE_BYTES * 2, len(hexstr)), line, text)
        try:
            data = bytes.fromhex(hexstr)
        except ValueError as exc:
            raise VxcAsmError("bad .raw hex: %s" % exc, line, text)
        return data

    def _parse_segment(self, bundle, segment: str, line: int, source_line: str) -> None:
        self._parse_instruction(bundle, segment, line, source_line)

    def parse_text(self, text: str) -> List[object]:
        """Parse assembly text into a list of ('proto', Bundle) / ('raw', bytes)."""
        items: List[Tuple[str, object]] = []
        lines = text.splitlines()
        in_block = False
        block_bundle = None
        block_line = 0
        block_source = ""
        for lineno, raw_line in enumerate(lines, 1):
            line = self._strip_comment(raw_line).strip()
            if not line:
                continue
            # Handle a line possibly containing braces and/or semicolons.
            pending = line
            while pending:
                pending = pending.strip()
                if not pending:
                    break
                if not in_block:
                    if pending.startswith("{") and not pending.startswith("{."):
                        in_block = True
                        block_bundle = self.Bundle()
                        block_line = lineno
                        block_source = raw_line
                        pending = pending[1:]
                        continue
                    if "}" in pending:
                        raise VxcAsmError("unmatched '}'", lineno, raw_line)
                    if pending.startswith("."):
                        # .raw must be the whole line
                        if pending.lower().startswith(".raw"):
                            items.append(("raw", self._parse_raw(pending, lineno)))
                            pending = ""
                            continue
                        raise VxcAsmError("unknown directive %r" % pending, lineno, raw_line)
                    segments = [s for s in pending.split(";") if s.strip()]
                    bundle = self.Bundle()
                    for seg in segments:
                        self._parse_segment(bundle, seg, lineno, raw_line)
                    items.append(("proto", bundle))
                    pending = ""
                else:
                    # inside a brace-delimited multi-line bundle
                    if pending.startswith("{"):
                        raise VxcAsmError("nested '{' is not allowed", lineno, raw_line)
                    if pending.startswith("}"):
                        items.append(("proto", block_bundle))
                        block_bundle = None
                        in_block = False
                        pending = pending[1:].strip()
                        if pending.startswith(";"):
                            pending = pending[1:].strip()
                        continue
                    if "}" in pending:
                        before, after = pending.split("}", 1)
                        for seg in [s for s in before.split(";") if s.strip()]:
                            self._parse_segment(block_bundle, seg, lineno, raw_line)
                        items.append(("proto", block_bundle))
                        block_bundle = None
                        in_block = False
                        pending = after.strip()
                        if pending.startswith(";"):
                            pending = pending[1:].strip()
                        if pending:
                            # remainder must be a raw directive or another bundle
                            # (not another slot in the just-closed bundle)
                            if pending.startswith("{"):
                                in_block = True
                                block_bundle = self.Bundle()
                                block_line = lineno
                                block_source = raw_line
                                pending = pending[1:]
                                continue
                            # Process the remainder as a new line/bundle.
                            raise VxcAsmError(
                                "unexpected text after '}': %r" % pending, lineno, raw_line)
                        continue
                    # normal text in block: semicolon-separated segments
                    for seg in [s for s in pending.split(";") if s.strip()]:
                        self._parse_segment(block_bundle, seg, lineno, raw_line)
                    pending = ""
        if in_block:
            raise VxcAsmError("unterminated '{' block starting at line %d" % block_line,
                              block_line, block_source)
        return items

    def assemble_bundles(self, text: str) -> bytes:
        """Assemble source text and return concatenated 64-byte encoded bundles."""
        items = self.parse_text(text)
        if not items:
            return b""
        out = bytearray()
        proto_run: List[object] = []

        def flush():
            nonlocal proto_run
            if proto_run:
                out.extend(self.encode_program_bundles(proto_run))
                proto_run = []

        for kind, obj in items:
            if kind == "raw":
                flush()
                out.extend(obj)  # already 64 bytes
            else:
                proto_run.append(obj)
        flush()
        return bytes(out)

    # Kept short for callers.
    assemble = assemble_bundles


def format_ops(runtime: VxcRuntime, slot_filter: Optional[str] = None) -> str:
    """Human-readable list of all opcodes and fields."""
    wanted = None
    if slot_filter:
        wanted = slot_filter.lower()
    out = []
    for od in runtime.op_defs:
        if wanted:
            kind = od.slot_kind.lower()
            short = {
                "tensorcorevectoralu": "vectoralu",
                "tensorcorevectorextended": "vectorextended",
                "tensorcorescalaralu": "scalaralu",
                "tensorcorevectorload": "vectorload",
                "tensorcorevectorstore": "vectorstore",
                "tensorcorevectorresult": "vectorresult",
                "tensorcoredma": "dma",
                "tensorcoreimmediates": "immediates",
                "tensorcorevectorscalar": "vectorscalar",
            }.get(kind, kind)
            if wanted not in kind and wanted not in short:
                continue
        fields = []
        for f in od.fields:
            if f.type == "enum":
                fields.append("%s:%s" % (f.name, f.enum_name))
            else:
                fields.append("%s:%s" % (f.name, f.type))
        out.append("%-24s %3d %-42s %s" % (
            od.slot_kind.replace("TensorCore", ""), od.opcode, od.name,
            ", ".join(fields) if fields else "-"))
    return "\n".join(out)


def _selftest() -> int:
    rt = VxcRuntime()
    print("libtpu %s base=%#x descriptors=%s" % (rt.version, rt.base, rt.descriptor_path))
    print("opcodes:", len(rt.op_defs))
    assert len(rt.op_defs) == 386, len(rt.op_defs)
    # Known good 64-byte record: vadd d=1 x=2 y=vreg3.
    src = "va0.vector_integer_add dest=1 x=2 y_src=0 y_vreg=3\n"
    got = rt.assemble(src)
    want = bytes.fromhex(
        "003c000f00f000000f00003c0000780000f00000003c000000f0000000"
        "c0030000001f0c40183800000000000000000000000000000000000000000f00007855"
    )
    assert len(got) == 64 and got[63] == 0x55
    if got != want:
        print("got :", got.hex())
        print("want:", want.hex())
        raise SystemExit("known vector_integer_add record mismatch")
    # All 386 ops: one bundle each, default fields, one native EncodeProgram call.
    typename_to_slot = {
        "TensorCoreVectorAlu": "va0",
        "TensorCoreVectorExtended": "ve0",
        "TensorCoreScalarAlu": "s0",
        "TensorCoreVectorLoad": "vl2",
        "TensorCoreVectorStore": "vstore",
        "TensorCoreVectorResult": "vr0",
        "TensorCoreDma": "dma",
        "TensorCoreImmediates": "imm",
        "TensorCoreVectorScalar": "vscalar",
    }
    lines = []
    for od in rt.op_defs:
        slot = typename_to_slot[od.slot_kind]
        if od.slot_kind == "TensorCoreScalarAlu" and od.opcode > 76:
            slot = "s1"          # scalar slot 0 only encodes opcodes 6..76
        elif od.slot_kind == "TensorCoreVectorAlu" and od.opcode > 128:
            slot = "va3"         # EUP opcodes 129..135 only exist in ALU slot 3
        lines.append("%s.%s" % (slot, od.name))
    data = rt.assemble("\n".join(lines))
    assert len(data) == 386 * 64
    assert all(data[i * 64 + 63] == 0x55 for i in range(386))
    print("all 386 opcodes encoded to 64-byte bundles with magic 0x55")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Assemble Viperfish/vxc TensorCore .s files via libtpu.so's real encoder.",
        epilog="One source line = one 64-byte bundle; use ';' or { ... } for parallel slots. "
               "See the module docstring for syntax.",
    )
    ap.add_argument("input", nargs="?", help="assembly file, or - for stdin (omit with --list-ops/--selftest)")
    ap.add_argument("-o", "--output", help="output file (default: print hex to stdout)")
    ap.add_argument("--format", choices=("bin", "hex", "proto"), default=None,
                    help="output format (default: bin with -o, hex without; proto = TensorCoreProgram wire bytes)")
    ap.add_argument("--lib", default=None, help="libtpu.so path (default: $LIBTPU or wheel path)")
    ap.add_argument("--descriptors", default=DEFAULT_DESCRIPTORS,
                    help="vxc_descriptors.pb path (default: checked-in extract)")
    ap.add_argument("--list-ops", nargs="?", const="", metavar="SLOT",
                    help="list all 386 opcodes (optionally filter by slot name)")
    ap.add_argument("--selftest", action="store_true", help="run encoder self-test")
    args = ap.parse_args(argv)

    try:
        rt = VxcRuntime(args.lib, args.descriptors)
    except Exception as exc:
        print("vxcasm: %s" % exc, file=sys.stderr)
        return 2

    if args.list_ops is not None:
        print(format_ops(rt, args.list_ops or None))
        return 0
    if args.selftest:
        return _selftest()
    if not args.input:
        ap.error("input file required (or use --list-ops/--selftest)")

    if args.input == "-":
        src = sys.stdin.read()
    else:
        try:
            with open(args.input, "r", encoding="utf-8") as f:
                src = f.read()
        except OSError as exc:
            print("vxcasm: %s" % exc, file=sys.stderr)
            return 2
    try:
        items = rt.parse_text(src)
        if args.format == "proto":
            prog = rt.Program()
            for kind, obj in items:
                if kind != "proto":
                    raise VxcAsmError("--format proto cannot include .raw directives")
                prog.bundles.add().CopyFrom(obj)
            data = prog.SerializeToString()
        else:
            data = rt.assemble_bundles(src)
    except VxcAsmError as exc:
        print("vxcasm: %s" % exc, file=sys.stderr)
        return 1
    except VxcRuntimeError as exc:
        print("vxcasm: %s" % exc, file=sys.stderr)
        return 2

    fmt = args.format or ("bin" if args.output else "hex")
    if fmt == "hex":
        text = "\n".join(data[i:i + BUNDLE_BYTES].hex()
                         for i in range(0, len(data), BUNDLE_BYTES))
        if text:
            print(text)
    else:
        if args.output:
            try:
                with open(args.output, "wb") as f:
                    f.write(data)
            except OSError as exc:
                print("vxcasm: %s" % exc, file=sys.stderr)
                return 2
        else:
            sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
