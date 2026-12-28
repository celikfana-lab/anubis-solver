#!/usr/bin/env python3
"""vfcasm -- assembler for the 416-variant Viperfish SparseCore / vfc ISA.

This assembler does not guess at Viperfish SparseCore bit layouts.  It:

  1. loads the `asic_sw.deepsea.vxc.vfc.isa` protobuf descriptors extracted
     from the shipped `libtpu.so` (the checked-in `vfc_descriptors.pb`, or a
     fresh extraction with `pfdesc.py`);
  2. builds real `SparseCoreScsProgram` / `SparseCoreTacProgram` /
     `SparseCoreTecProgram` protobufs;
  3. hands them to libtpu.so's own VFC native encoder and decoder.

The three VFC program roots are selected with `--program scs|tac|tec`.
SCS and TAC bundles are 32 and 64 bytes respectively per DMA chunk; TEC
bundles are 64 bytes per DMA chunk.  The actual encoded instruction payload
inside a bundle is 24 bytes (SCS/TAC) or 59 bytes (TEC), as reported by the
native codec's GetBytesPerBundle; the DMA record size is reported by
GetBytesPerDmaChunk and includes padding.

Note on TAC: in libtpu 0.0.54, `tpu::EncodeProgram<EncoderVfSparseCoreTac,
SparseCoreTacProgram>` fails with "Invalid program." because its proxy RTTI
uses `typeid(const SparseCoreTacProgram*)` while the program-level proxy
stores a `SparseCoreTacProgram`.  VFC therefore uses the native top-level
EncodeProgram for SCS/TEC and the TAC codec's native
`SparseCoreTacCodecBase::Encode` for TAC.  Both are libtpu's real VFC encoder;
the TAC codec produces the same bytes as the program-level path.  Native
DecodeProgram works for all three roots.

A native-encoder detail: the envelope/metadata fields `latency` and `bit_width`
(including the sideband copies) are present in the protos and accepted here,
but libtpu 0.0.54's VFC encoders do not serialize them into the DMA record;
native decode returns their defaults (latency 1, bit_width 0).  Operand widths
are enforced by the native encoder (for example imm_0..imm_5 are 19-bit and
wider values are masked), not guessed here.

Syntax
------
One line is one bundle; multiple slots in one bundle are separated by `;`.
`{ ... }` groups several lines into one bundle, and `#` or `//` starts a
comment:

    # scalar halt in the SCS root
    s0.halt

    # same bundle style with multiple slots in TEC
    {                     # a multi-line bundle needs braces
        s0.integer_add dest=1 x=2 y=SREG3
        va0.vector_integer_add dest=1 x=2 y=3
        imm imm_0=0x12345678
    }

The slot prefix may be omitted when the opcode determines a single slot
family; the assembler picks the first free slot that can encode that opcode.
Names that exist in both scalar ALU and scalar miscellaneous (for example
`integer_add`) are ambiguous and need an explicit prefix.  Explicit prefixes
are:

    s0 s1                scalar_alu.scalar_alu_0 .. 1
    sm misc              scalar_misc
    stream               stream (mutually exclusive with dma/scalar_alu)
    dma                  dma (SparseCoreDma for SCS/TAC, SparseCoreTecDma for TEC)
    va0 va1 va2          vector_alu_0 .. 2 (TEC only)
    ve0                  vector_extended (TEC only)
    vl0                  vector_load (TEC only)
    vstore               vector_store (TEC only)
    vr0                  vector_result (TEC only)
    imm                  immediates sideband (imm_0..imm_5)
    vscalar              vector_scalar sideband (vs0..vs3)

`imm imm_0=...` and `vscalar vs0=...` are sideband pseudo-instructions.
`imm.no_instructions` / `vscalar.no_instructions` set the sideband's explicit
oneof case.  `.raw <record hex digits>` inserts a complete encoded bundle
verbatim (32 bytes for SCS, 64 bytes for TAC/TEC).

Operands are `field=value`, separated by whitespace or commas.  Values are
decimal/hex integers, enum constants (case-insensitive, full constant or the
part after the enum prefix), or true/false for bool fields.  Envelope fields
`predication` (alias `pred`), `predication_inversion` (alias `pred_inv`),
`latency`, and `bit_width` are accepted on every instruction-bearing slot.
For TEC vector ALU ops with both `y_src` and `y_vreg`, `y=3` is shorthand for
`y_src=VECTOR_Y_VREG,y_vreg=3`.

Examples:
    vfcasm.py --program scs program.s -o program.bin
    vfcasm.py --program tec program.s
    vfcasm.py --list-ops
    vfcasm.py --selftest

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
DEFAULT_DESCRIPTORS = os.path.join(HERE, "vfc_descriptors.pb")

# DMA record bytes returned by GetBytesPerDmaChunk for each root.  The native
# codec's GetBytesPerBundle values are 24/24/59; one bundle occupies one DMA
# chunk for all three roots (GetBundlesPerDmaChunk == 1).
RECORD_BYTES = {"scs": 32, "tac": 64, "tec": 64}
BUNDLE_BYTES = 64  # backward-friendly name for the largest/default record size

PROGRAM_PREFIX = "asic_sw.deepsea.vxc.vfc.isa."

_ROOT_INFO = {
    "scs": {
        "label": "Scs",
        "program_message": PROGRAM_PREFIX + "SparseCoreScsProgram",
        "bundle_message": PROGRAM_PREFIX + "SparseCoreScsBundle",
        "bytes_per_bundle": 24,
        "bytes_per_dma_chunk": 32,
        "bundles_per_dma_chunk": 1,
        "record_bytes": 32,
        "encoder": "tpu::EncodeProgram<EncoderVfSparseCoreScs, SparseCoreScsProgram>",
        "decoder": "tpu::DecodeProgram<SparseCoreScsProgram, DecoderVfSparseCoreScs>",
    },
    "tac": {
        "label": "Tac",
        "program_message": PROGRAM_PREFIX + "SparseCoreTacProgram",
        "bundle_message": PROGRAM_PREFIX + "SparseCoreTacBundle",
        "bytes_per_bundle": 24,
        "bytes_per_dma_chunk": 64,
        "bundles_per_dma_chunk": 1,
        "record_bytes": 64,
        "encoder": "SparseCoreTacCodecBase<...>::Encode (native codec fallback)",
        "decoder": "tpu::DecodeProgram<SparseCoreTacProgram, DecoderVfSparseCoreTac>",
    },
    "tec": {
        "label": "Tec",
        "program_message": PROGRAM_PREFIX + "SparseCoreTecProgram",
        "bundle_message": PROGRAM_PREFIX + "SparseCoreTecBundle",
        "bytes_per_bundle": 59,
        "bytes_per_dma_chunk": 64,
        "bundles_per_dma_chunk": 1,
        "record_bytes": 64,
        "encoder": "tpu::EncodeProgram<EncoderVfSparseCoreTec, SparseCoreTecProgram>",
        "decoder": "tpu::DecodeProgram<SparseCoreTecProgram, DecoderVfSparseCoreTec>",
    },
}

# Addresses are libtpu-0.0.54 RVAs.  `resolve_addresses` has an nm-based
# fallback for another unstripped wheel with the same symbols.
_ROOT_ADDRS_0_0_54 = {
    "scs": {
        "program_ctor": 0x129E7110,
        "bundle_ctor": 0x129E7E00,
        "encode_program": 0x12682710,
        "decode_program": 0x126834B0,
        "codec_ctor": 0xB4770F0,
        "codec_encode": 0xB4794C0,
        "bytes_per_bundle_getter": 0xB479E20,
        "bytes_per_dma_chunk_getter": 0xB477700,
        "bundles_per_dma_chunk_getter": 0xB479E40,
    },
    "tac": {
        "program_ctor": 0x129E8460,
        "bundle_ctor": 0x129E9150,
        "encode_program": 0x12682890,
        "decode_program": 0x126837A0,
        "codec_ctor": 0x115F5E50,
        "codec_encode": 0x115F72A0,
        "bytes_per_bundle_getter": 0x115F7E70,
        "bytes_per_dma_chunk_getter": 0x115F7EB0,
        "bundles_per_dma_chunk_getter": 0x115F7E90,
    },
    "tec": {
        "program_ctor": 0x129E9C00,
        "bundle_ctor": 0x129EB030,
        "encode_program": 0x12682A10,
        "decode_program": 0x12683A90,
        "codec_ctor": 0xB477960,
        "codec_encode": 0xB47BC40,
        "bytes_per_bundle_getter": 0xB47CA40,
        "bytes_per_dma_chunk_getter": 0xB4783D0,
        "bundles_per_dma_chunk_getter": 0xB47CA60,
    },
}

_TOP_MANGLED = {
    "parse_from_array": "_ZN6proto211MessageLite14ParseFromArrayEPKvi",
    "scs": {
        "program_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreScsProgramC2EPN6proto25ArenaE",
        "bundle_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa19SparseCoreScsBundleC2EPN6proto25ArenaE",
        "encode_program": (
            "_ZN3tpu13EncodeProgramIN9viperfish3isa22EncoderVfSparseCoreScsE"
            "N7asic_sw7deepsea3vxc3vfc3isa20SparseCoreScsProgramEEEN4absl8StatusOrINS_"
            "21TpuTypedHostDmaBufferIhLi32EEEEERKT0_"
        ),
        "decode_program": (
            "_ZN3tpu13DecodeProgramIN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreScsProgramE"
            "N9viperfish3isa22DecoderVfSparseCoreScsEEEN4absl8StatusOrIT_EENSA_4SpanIKhEE"
        ),
    },
    "tac": {
        "program_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTacProgramC2EPN6proto25ArenaE",
        "bundle_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa19SparseCoreTacBundleC2EPN6proto25ArenaE",
        "encode_program": (
            "_ZN3tpu13EncodeProgramIN9viperfish3isa22EncoderVfSparseCoreTacE"
            "N7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTacProgramEEEN4absl8StatusOrINS_"
            "21TpuTypedHostDmaBufferIhLi32EEEEERKT0_"
        ),
        "decode_program": (
            "_ZN3tpu13DecodeProgramIN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTacProgramE"
            "N9viperfish3isa22DecoderVfSparseCoreTacEEEN4absl8StatusOrIT_EENSA_4SpanIKhEE"
        ),
    },
    "tec": {
        "program_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTecProgramC2EPN6proto25ArenaE",
        "bundle_ctor": "_ZN7asic_sw7deepsea3vxc3vfc3isa19SparseCoreTecBundleC2EPN6proto25ArenaE",
        "encode_program": (
            "_ZN3tpu13EncodeProgramIN9viperfish3isa22EncoderVfSparseCoreTecE"
            "N7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTecProgramEEEN4absl8StatusOrINS_"
            "21TpuTypedHostDmaBufferIhLi32EEEEERKT0_"
        ),
        "decode_program": (
            "_ZN3tpu13DecodeProgramIN7asic_sw7deepsea3vxc3vfc3isa20SparseCoreTecProgramE"
            "N9viperfish3isa22DecoderVfSparseCoreTecEEEN4absl8StatusOrIT_EENSA_4SpanIKhEE"
        ),
    },
}

# slot id -> (bundle field name, scalar subfield or None, instruction slot kind).
# The DMA slot kind is root-dependent and substituted by VfcRuntime.
SLOT_INFO = {
    "s0": ("scalar_alu", "scalar_alu_0", "SparseCoreScalarAlu"),
    "s1": ("scalar_alu", "scalar_alu_1", "SparseCoreScalarAlu"),
    "sm": ("scalar_misc", None, "SparseCoreScalarMisc"),
    "stream": ("stream", None, "SparseCoreStream"),
    "dma": ("dma", None, "SparseCoreDma"),
    "va0": ("vector_alu_0", None, "SparseCoreTecVectorAlu"),
    "va1": ("vector_alu_1", None, "SparseCoreTecVectorAlu"),
    "va2": ("vector_alu_2", None, "SparseCoreTecVectorAlu"),
    "ve0": ("vector_extended", None, "SparseCoreTecVectorExtended"),
    "vl0": ("vector_load", None, "SparseCoreTecVectorLoad"),
    "vstore": ("vector_store", None, "SparseCoreTecVectorStore"),
    "vr0": ("vector_result", None, "SparseCoreTecVectorResult"),
    "imm": ("immediates", None, "SparseCoreImmediates"),
    "vscalar": ("vector_scalar", None, "SparseCoreVectorScalar"),
}
_ROOT_EXTRA_SLOTS = {
    "scs": ("s0", "s1", "sm", "stream", "dma", "imm", "vscalar"),
    "tac": ("s0", "s1", "sm", "stream", "dma", "imm", "vscalar"),
    "tec": ("s0", "s1", "sm", "stream", "dma", "va0", "va1", "va2",
            "ve0", "vl0", "vstore", "vr0", "imm", "vscalar"),
}
_SLOT_ORDER = {sid: i for i, sid in enumerate((
    "s0", "s1", "sm", "stream", "dma",
    "va0", "va1", "va2", "ve0", "vl0", "vstore", "vr0",
    "imm", "vscalar",
))}

# Human-friendly slot names accepted before '.' or ':'.
_SLOT_PREFIXES = {
    # scalar ALU
    "s0": "s0", "sc0": "s0", "scalar0": "s0", "scalar_alu_0": "s0", "scalaralu0": "s0",
    "s1": "s1", "sc1": "s1", "scalar1": "s1", "scalar_alu_1": "s1", "scalaralu1": "s1",
    # scalar miscellaneous
    "sm": "sm", "smisc": "sm", "misc": "sm", "scalar_misc": "sm", "scalarmisc": "sm",
    # stream / DMA
    "stream": "stream", "str": "stream", "stream_alu": "stream",
    "dma": "dma", "vector_dma": "dma", "tecdma": "dma",
    # TEC vector ALU
    "va0": "va0", "v0": "va0", "alu0": "va0", "vector_alu_0": "va0", "vectoralu0": "va0",
    "va1": "va1", "v1": "va1", "alu1": "va1", "vector_alu_1": "va1", "vectoralu1": "va1",
    "va2": "va2", "v2": "va2", "alu2": "va2", "vector_alu_2": "va2", "vectoralu2": "va2",
    # TEC vector extended / load / store / result
    "ve0": "ve0", "vext": "ve0", "vext0": "ve0", "ext0": "ve0", "vx0": "ve0",
    "vector_extended": "ve0", "vector_extended_0": "ve0",
    "vl0": "vl0", "vload": "vl0", "load": "vl0", "ld0": "vl0", "load0": "vl0",
    "vector_load": "vl0", "vector_load_0": "vl0",
    "vstore": "vstore", "vst": "vstore", "st": "vstore", "store": "vstore",
    "vector_store": "vstore",
    "vr0": "vr0", "vres": "vr0", "res": "vr0", "result": "vr0", "res0": "vr0",
    "result0": "vr0", "vector_result": "vr0", "vector_result_0": "vr0",
    # sidebands
    "imm": "imm", "imms": "imm", "immediates": "imm", "immediate": "imm",
    "vscalar": "vscalar", "vsc": "vscalar", "vs": "vscalar",
    "vector_scalar": "vscalar", "vs_sideband": "vscalar",
}

_SLOT_FAMILY_CANDIDATES = {
    "SparseCoreScalarAlu": ("s0", "s1"),
    "SparseCoreScalarMisc": ("sm",),
    "SparseCoreStream": ("stream",),
    "SparseCoreDma": ("dma",),
    "SparseCoreTecDma": ("dma",),
    "SparseCoreTecVectorAlu": ("va0", "va1", "va2"),
    "SparseCoreTecVectorExtended": ("ve0",),
    "SparseCoreTecVectorLoad": ("vl0",),
    "SparseCoreTecVectorStore": ("vstore",),
    "SparseCoreTecVectorResult": ("vr0",),
    "SparseCoreImmediates": ("imm",),
    "SparseCoreVectorScalar": ("vscalar",),
}

_FULL_SLOT_KINDS = (
    "SparseCoreScalarAlu",
    "SparseCoreScalarMisc",
    "SparseCoreStream",
    "SparseCoreDma",
    "SparseCoreTecDma",
    "SparseCoreTecVectorAlu",
    "SparseCoreTecVectorExtended",
    "SparseCoreTecVectorLoad",
    "SparseCoreTecVectorStore",
    "SparseCoreTecVectorResult",
    "SparseCoreImmediates",
    "SparseCoreVectorScalar",
)

# Envelope metadata fields allowed in assembly, plus their aliases.
_ENVELOPE_ALIASES = {
    "pred": "predication",
    "pred_inv": "predication_inversion",
}


def _span(a: int, b: int, exclude: Iterable[int] = ()) -> frozenset:
    return frozenset(range(a, b + 1)) - frozenset(exclude)


# Exact encoder legality per root and slot.  These were derived from the
# native slot-encoder switch tables and verified against libtpu's codecs.
# The scalar ALU / vector ALU slots have different opcode subsets, just as in
# VXC; the outer slot encoder returns an absl InvalidArgument error for an
# unsupported opcode, and we reject it before calling the native encoder.
_SUPPORTED_OPCODES = {
    "scs": {
        "s0": _span(6, 87, {58, 60, 72}),
        "s1": _span(6, 105, {58, 60, 72, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 92}),
        "sm": _span(6, 105, {52, 53, 54, 55, 56, 57, 74, 75}),
        "stream": _span(6, 8),
        "dma": _span(6, 8),
        "imm": frozenset({10}),
        "vscalar": frozenset({12}),
    },
    "tac": {
        "s0": _span(6, 92, {44, 45, 58, 71, 74, 75, 88, 89, 90, 91}),
        "s1": _span(6, 105, {
            44, 45, 58, 71, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87,
            92, 99, 100,
        }),
        "sm": _span(6, 105),
        "stream": _span(6, 8),
        "dma": _span(6, 8),
        "imm": frozenset({10}),
        "vscalar": frozenset({12}),
    },
    "tec": {
        "s0": _span(6, 92, {44, 45, 71, 74, 75, 88, 89, 90, 91}),
        "s1": _span(6, 105, {
            44, 45, 71, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87,
            92, 99, 100,
        }),
        "sm": _span(6, 105),
        "stream": _span(6, 9),
        "dma": _span(6, 8),
        "va0": _span(6, 150),
        "va1": _span(6, 152, {83}),
        "va2": _span(6, 82) | frozenset({151, 152, 153}),
        "ve0": _span(6, 33),
        "vl0": _span(6, 10),
        "vstore": _span(6, 20),
        "vr0": _span(6, 13),
        "imm": frozenset({10}),
        "vscalar": frozenset({12}),
    },
}


def normalize_program(program: str) -> str:
    p = (program or "").strip().lower()
    if p not in _ROOT_INFO:
        raise ValueError("program must be one of scs, tac, tec (got %r)" % (program,))
    return p


def slot_accepts_opcode(program: str, slot: str, opcode: int) -> bool:
    p = normalize_program(program)
    return opcode in _SUPPORTED_OPCODES[p].get(slot, frozenset())


class VfcAsmError(Exception):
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


class VfcRuntimeError(RuntimeError):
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
    slot_kind: str               # SparseCoreScalarAlu, ...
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
    raise VfcRuntimeError("libtpu load base not found in /proc/self/maps for %s" % path)


def _detect_version() -> str:
    try:
        from importlib.metadata import version
        return version("libtpu")
    except Exception:
        return "0.0.54"


def _nm_addresses(lib_path: str, program: str, keys: Sequence[str]) -> Dict[str, int]:
    """Resolve VFC symbols from an unstripped ELF via nm (fallback)."""
    try:
        out = subprocess.check_output(
            ["nm", "--defined-only", lib_path], text=True, errors="replace", timeout=120
        )
    except Exception as exc:
        raise VfcRuntimeError("unknown libtpu version and nm symbol lookup failed: %s" % exc)
    lines = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            try:
                lines.append((int(parts[0], 16), parts[2]))
            except ValueError:
                pass
    label = _ROOT_INFO[program]["label"]
    codec_token = "SparseCore%sCodecBase" % label
    found: Dict[str, int] = {}
    wanted = {v: k for k, v in _TOP_MANGLED[program].items()}
    wanted[_TOP_MANGLED["parse_from_array"]] = "parse_from_array"
    for addr, name in lines:
        key = wanted.get(name)
        if key is not None and key not in found:
            found[key] = addr
        if codec_token not in name:
            continue
        if "codec_ctor" not in found and name.endswith("EEC2Ev"):
            found["codec_ctor"] = addr
        elif "codec_encode" not in found and "6EncodeERKS" in name and name.endswith("SpanIhEE"):
            # Exclude DmaEncode by the exact main method prefix.
            found["codec_encode"] = addr
        elif "bytes_per_bundle_getter" not in found and name.endswith("GetBytesPerBundleEv"):
            found["bytes_per_bundle_getter"] = addr
        elif "bytes_per_dma_chunk_getter" not in found and name.endswith("GetBytesPerDmaChunkEv"):
            found["bytes_per_dma_chunk_getter"] = addr
        elif "bundles_per_dma_chunk_getter" not in found and name.endswith("GetBundlesPerDmaChunkEv"):
            found["bundles_per_dma_chunk_getter"] = addr
    missing = sorted(set(keys) - set(found))
    if missing:
        raise VfcRuntimeError(
            "could not resolve vfc/%s symbols from %s: %s" %
            (program, lib_path, ", ".join(missing))
        )
    return found


def resolve_addresses(lib_path: str, version: str, program: str) -> Dict[str, int]:
    program = normalize_program(program)
    keys = list(_ROOT_ADDRS_0_0_54[program].keys()) + ["parse_from_array"]
    if version == "0.0.54":
        addrs = dict(_ROOT_ADDRS_0_0_54[program])
        addrs["parse_from_array"] = 0x1402E7F0
        return addrs
    addrs: Dict[str, int] = {}
    for key in keys:
        env = os.environ.get("VFC_%s_ADDR_%s" % (program.upper(), key.upper()))
        if env:
            addrs[key] = int(env, 0)
    if len(addrs) == len(keys):
        return addrs
    found = _nm_addresses(lib_path, program, keys)
    for key, addr in found.items():
        addrs.setdefault(key, addr)
    return addrs


def _enum_info(field) -> Tuple[Optional[str], Optional[Dict[str, int]], Optional[Dict[int, str]]]:
    if field.enum_type is None:
        return None, None, None
    enum = field.enum_type
    by_name: Dict[str, int] = {}
    by_value: Dict[int, str] = {}
    fulls: List[Tuple[str, int]] = []
    for value in enum.values:
        full = value.name.upper()
        fulls.append((full, value.number))
        by_name[full] = value.number
        by_value.setdefault(value.number, full)
    # Friendly suffix aliases: strip the common constant prefix of the enum
    # (PREDICATION_, PREDICATE_DEST_, SCALAR_Y_, DMA_MEMORY_ID_, ...).
    if fulls:
        common = os.path.commonprefix([name for name, _ in fulls])
        if "_" in common:
            common = common[:common.rfind("_") + 1]
        else:
            common = ""
        if common:
            for full, number in fulls:
                if full.startswith(common) and len(full) > len(common):
                    by_name.setdefault(full[len(common):], number)
    prefix = enum.name.upper() + "_"
    for full, number in fulls:
        if full.startswith(prefix) and len(full) > len(prefix):
            by_name.setdefault(full[len(prefix):], number)
    if enum.name == "SparsecoreVectorY":
        for full, number in fulls:
            if full.startswith("SPARSECORE_VECTOR_Y_"):
                suffix = full[len("SPARSECORE_VECTOR_Y_"):]
                by_name.setdefault(suffix, number)
                by_name.setdefault("VECTOR_Y_" + suffix, number)
    # Common assembly shorthands for predicates.
    if enum.name == "Predication":
        by_name.setdefault("ALWAYS", 14)
        by_name.setdefault("NEVER", 15)
        for i in range(14):
            by_name.setdefault("P%d" % i, i)
            by_name.setdefault("PREG%d" % i, i)
    if enum.name == "PredicateDest":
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


class VfcRuntime:
    """Python-proto -> libtpu native VFC encoder/decoder bridge."""

    def __init__(self, lib_path: Optional[str] = None, descriptor_path: Optional[str] = None,
                 version: Optional[str] = None, program: str = "scs"):
        self.program = normalize_program(program)
        self.info = _ROOT_INFO[self.program]
        self.record_bytes = self.info["record_bytes"]
        self.bytes_per_bundle = self.info["bytes_per_bundle"]
        self.bytes_per_dma_chunk = self.info["bytes_per_dma_chunk"]
        self.bundles_per_dma_chunk = self.info["bundles_per_dma_chunk"]
        self.lib_path = os.path.realpath(lib_path or DEFAULT_LIB)
        self.descriptor_path = descriptor_path or DEFAULT_DESCRIPTORS
        if not os.path.exists(self.lib_path):
            raise VfcRuntimeError("libtpu not found: %s" % self.lib_path)
        if not os.path.exists(self.descriptor_path):
            raise VfcRuntimeError(
                "vfc descriptors not found: %s (extract with pfdesc.py)" % self.descriptor_path
            )
        self.version = version or _detect_version()
        self._cdll = ctypes.CDLL(self.lib_path, mode=ctypes.RTLD_LOCAL)
        self.base = _find_lib_base(self.lib_path)
        self.addrs = resolve_addresses(self.lib_path, self.version, self.program)
        self.pool = load_descriptors(self.descriptor_path)
        self.Program = descriptor_class(self.pool, self.info["program_message"])
        self.Bundle = descriptor_class(self.pool, self.info["bundle_message"])
        self._build_schema()
        # ctypes prototypes
        self._program_ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
            self.base + self.addrs["program_ctor"]
        )
        self._bundle_ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
            self.base + self.addrs["bundle_ctor"]
        )
        self._parse_from_array = ctypes.CFUNCTYPE(
            ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int
        )(self.base + self.addrs["parse_from_array"])
        self._encode_program = ctypes.CFUNCTYPE(
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        )(self.base + self.addrs["encode_program"])
        self._decode_program = ctypes.CFUNCTYPE(
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
        )(self.base + self.addrs["decode_program"])
        # The codec object is needed for the TAC encoder fallback, and is also
        # how we verify the native GetBytesPer* values.
        self._codec = (ctypes.c_ubyte * 0x100)()
        ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(
            self.base + self.addrs["codec_ctor"]
        )(self._codec)
        self._codec_encode = ctypes.CFUNCTYPE(
            ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_uint64
        )(self.base + self.addrs["codec_encode"])
        self._get_bytes_per_bundle = ctypes.CFUNCTYPE(
            ctypes.c_uint32, ctypes.c_void_p
        )(self.base + self.addrs["bytes_per_bundle_getter"])
        self._get_bytes_per_dma_chunk = ctypes.CFUNCTYPE(
            ctypes.c_uint32, ctypes.c_void_p
        )(self.base + self.addrs["bytes_per_dma_chunk_getter"])
        self._get_bundles_per_dma_chunk = ctypes.CFUNCTYPE(
            ctypes.c_uint32, ctypes.c_void_p
        )(self.base + self.addrs["bundles_per_dma_chunk_getter"])

    # ---- schema extraction from descriptors ---------------------------------
    def _build_schema(self) -> None:
        # Build the complete 416-variant union across all 12 slot message kinds
        # so selftest/list-ops can report the full ISA, and then select the
        # subset available in this program root for assembly.
        full_op_defs: List[OpDef] = []
        full_by_slot: Dict[str, List[OpDef]] = {}
        all_field_defs: Dict[str, Dict[str, FieldDef]] = {}
        for kind in _FULL_SLOT_KINDS:
            desc = self.pool.FindMessageTypeByName(PROGRAM_PREFIX + kind)
            if desc is None:
                raise VfcRuntimeError("descriptor missing VFC slot message %s" % kind)
            fd: Dict[str, FieldDef] = {}
            for f in desc.fields:
                if f.label == 3 or f.containing_oneof is not None:
                    continue
                fkind, ename, enames, by_value = _field_kind(f)
                if fkind in ("uint32", "bool", "enum"):
                    fd[f.name] = FieldDef(
                        f.name, f.number, fkind, ename, enames, by_value
                    )
            all_field_defs[kind] = fd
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
                        fkind, ename, enames, by_value = _field_kind(pf)
                        if fkind in ("uint32", "bool", "enum"):
                            fields.append(FieldDef(
                                name=pf.name, number=pf.number, type=fkind,
                                enum_name=ename, enum_values=enames,
                                enum_by_value=by_value,
                            ))
                od = OpDef(
                    slot_kind=kind,
                    opcode=f.number,
                    name=f.name,
                    type_name=f.message_type.name if f.message_type else "",
                    fields=fields,
                )
                full_op_defs.append(od)
                full_by_slot.setdefault(kind, []).append(od)
        self.all_field_defs = all_field_defs
        self.full_op_defs = sorted(
            full_op_defs, key=lambda o: (_FULL_SLOT_KINDS.index(o.slot_kind), o.opcode)
        )
        self.full_op_by_name: Dict[str, List[OpDef]] = {}
        for od in self.full_op_defs:
            self.full_op_by_name.setdefault(od.name, []).append(od)
        self.full_op_by_slot = {
            k: sorted(v, key=lambda o: o.opcode) for k, v in full_by_slot.items()
        }

        # Root-specific slot table: TEC uses SparseCoreTecDma, SCS/TAC use
        # SparseCoreDma; TEC also has the vector slots.
        self.slot_info: Dict[str, Tuple[str, Optional[str], str]] = {}
        for sid in _ROOT_EXTRA_SLOTS[self.program]:
            bfield, subfield, kind = SLOT_INFO[sid]
            if sid == "dma" and self.program == "tec":
                kind = "SparseCoreTecDma"
            self.slot_info[sid] = (bfield, subfield, kind)
        self.slot_kinds = {v[2] for v in self.slot_info.values()}
        self.op_defs = [od for od in self.full_op_defs if od.slot_kind in self.slot_kinds]
        self.op_by_name: Dict[str, List[OpDef]] = {}
        for od in self.op_defs:
            self.op_by_name.setdefault(od.name, []).append(od)
        self.op_by_slot: Dict[str, List[OpDef]] = {
            k: sorted([od for od in self.op_defs if od.slot_kind == k],
                      key=lambda o: o.opcode)
            for k in self.slot_kinds
        }
        self.supported = _SUPPORTED_OPCODES[self.program]

    # ---- value parsing -------------------------------------------------------
    @staticmethod
    def parse_int(text: str, what: str = "value") -> int:
        try:
            return int(text, 0)
        except ValueError:
            try:
                return int(text, 10)
            except ValueError:
                raise VfcAsmError("invalid integer for %s: %r" % (what, text))

    @staticmethod
    def parse_bool(text: str, what: str = "value") -> bool:
        s = text.strip().lower()
        if s in ("1", "true", "t", "yes", "y", "on"):
            return True
        if s in ("0", "false", "f", "no", "n", "off"):
            return False
        raise VfcAsmError("invalid bool for %s: %r" % (what, text))

    def parse_field_value(self, fdef: FieldDef, text: str):
        what = fdef.name
        if fdef.type == "bool":
            return self.parse_bool(text, what)
        if fdef.type == "uint32":
            val = self.parse_int(text, what)
            if val < 0 or val > 0xFFFFFFFF:
                raise VfcAsmError("%s out of uint32 range: %s" % (what, text))
            return val
        if fdef.type == "enum":
            s = text.strip()
            try:
                val = int(s, 0)
            except ValueError:
                val = None
            names = fdef.enum_values or {}
            if val is None:
                key = s.upper()
                if key in names:
                    return names[key]
                raise VfcAsmError(
                    "unknown %s value %r (try %s)" % (
                        fdef.enum_name or what, text,
                        ", ".join(sorted(list(names.keys()))[:8]) +
                        (" ..." if len(names) > 8 else ""))
                )
            if names and val not in (fdef.enum_by_value or {}):
                raise VfcAsmError(
                    "invalid %s enum value %d for %s" % (fdef.enum_name or "enum", val, what)
                )
            return val
        raise VfcAsmError("unsupported field type %s" % fdef.type)

    # ---- native encode / decode ---------------------------------------------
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

    def _encode_bundle_codec(self, raw_bundle: bytes) -> bytes:
        """Encode one serialized bundle through the native root codec."""
        bbuf = (ctypes.c_ubyte * max(0x800, len(raw_bundle) + 0x100))()
        self._bundle_ctor(bbuf, None)
        data = ctypes.create_string_buffer(raw_bundle, len(raw_bundle))
        if not self._parse_from_array(bbuf, data, len(raw_bundle)):
            raise VfcRuntimeError("native %s ParseFromArray failed" % self.info["bundle_message"])
        out = (ctypes.c_ubyte * self.record_bytes)()
        status = self._codec_encode(self._codec, bbuf, out, self.record_bytes)
        if status != 1:
            raise VfcRuntimeError(
                "libtpu vfc/%s codec Encode failed: status=%#x %s" %
                (self.program, status, self._decode_absl_status(status))
            )
        return bytes(out)

    def encode_bundle(self, bundle) -> bytes:
        """Encode one VFC Bundle proto through libtpu's native encoder."""
        return self.encode_program_bundles([bundle])

    def encode_program_bundles(self, bundles: Sequence) -> bytes:
        """Encode a non-empty sequence of Bundle protos as root DMA records."""
        if not bundles:
            return b""
        if self.program == "tac":
            # Work around libtpu 0.0.54's TAC EncodeProgram typeid bug by
            # encoding each bundle with the native TAC codec.
            raw = self.Program()
            for b in bundles:
                raw.bundles.add().CopyFrom(b)
            out = bytearray()
            for b in raw.bundles:
                out.extend(self._encode_bundle_codec(b.SerializeToString()))
            if len(out) != len(bundles) * self.record_bytes:
                raise VfcRuntimeError(
                    "libtpu encoded %d bytes for %d TAC bundles (expected %d)" %
                    (len(out), len(bundles), len(bundles) * self.record_bytes)
                )
            return bytes(out)

        prog = self.Program()
        for b in bundles:
            prog.bundles.add().CopyFrom(b)
        raw_bytes = prog.SerializeToString()
        pbuf = (ctypes.c_ubyte * max(0x400, len(raw_bytes) + 0x100))()
        self._program_ctor(pbuf, None)
        data = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
        if not self._parse_from_array(pbuf, data, len(raw_bytes)):
            raise VfcRuntimeError("native %s ParseFromArray failed" % self.info["program_message"])
        sret = (ctypes.c_ubyte * 0x40)()
        self._encode_program(sret, pbuf)
        status = struct.unpack_from("<Q", bytes(sret), 0)[0]
        if status != 1:
            raise VfcRuntimeError(
                "libtpu vfc/%s %s failed: %s" %
                (self.program, self.info["encoder"], self._decode_absl_status(status))
            )
        ptr, size = struct.unpack_from("<QQ", bytes(sret), 8)
        out = ctypes.string_at(ptr, size)
        if len(out) != len(bundles) * self.record_bytes:
            raise VfcRuntimeError(
                "libtpu encoded %d bytes for %d %s bundles (expected %d)" %
                (len(out), len(bundles), self.program, len(bundles) * self.record_bytes)
            )
        return out

    def decode_bundles(self, data: bytes):
        """Decode raw root DMA records into a Program protobuf via DecodeProgram."""
        if not data:
            return self.Program()
        if len(data) % self.record_bytes:
            raise ValueError(
                "%s body is not a multiple of %d bytes" % (self.program, self.record_bytes)
            )
        buf = ctypes.create_string_buffer(data, len(data))
        sret = (ctypes.c_ubyte * 0x100)()
        self._decode_program(sret, ctypes.addressof(buf), len(data))
        status = struct.unpack_from("<Q", bytes(sret), 0)[0]
        if status != 1:
            raise VfcRuntimeError(
                "libtpu vfc/%s %s failed: %s" %
                (self.program, self.info["decoder"], self._decode_absl_status(status))
            )
        prog_ptr = ctypes.addressof(sret) + 8
        ser = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
            self.base + 0x1402F600
        )
        out = (ctypes.c_ubyte * 0x40)()
        ser(out, prog_ptr)
        ptr, size, _cap = struct.unpack_from("<QQQ", bytes(out), 0)
        raw = ctypes.string_at(ptr, size)
        prog = self.Program()
        prog.ParseFromString(raw)
        return prog

    # ---- instruction parsing / bundle construction ---------------------------
    @staticmethod
    def _strip_comment(line: str) -> str:
        out = line
        for marker in ("#", "//"):
            idx = out.find(marker)
            if idx >= 0:
                out = out[:idx]
        return out

    def _slot_message(self, bundle, sid: str, line: int, text: str):
        bfield, subfield, _ = self.slot_info[sid]
        if bfield in ("scalar_alu", "dma", "stream"):
            for other in ("scalar_alu", "dma", "stream"):
                if other == bfield:
                    continue
                try:
                    if bundle.HasField(other):
                        raise VfcAsmError(
                            "bundle already has %s; %s is mutually exclusive with it" %
                            (other, bfield), line, text)
                except ValueError:
                    pass
        msg = getattr(bundle, bfield)
        if subfield:
            msg = getattr(msg, subfield)
        return msg

    def _slot_occupied(self, bundle, sid: str) -> bool:
        bfield, subfield, _ = self.slot_info[sid]
        if not bundle.HasField(bfield):
            return False
        if subfield:
            return getattr(bundle, bfield).HasField(subfield)
        return True

    def _slot_conflict_free(self, bundle, sid: str) -> bool:
        bfield = self.slot_info[sid][0]
        if bfield in ("scalar_alu", "dma", "stream"):
            for other in ("scalar_alu", "dma", "stream"):
                if other != bfield and bundle.HasField(other):
                    return False
        return True

    def _lookup_op(self, token: str, line: int, text: str) -> Tuple[Optional[str], OpDef]:
        explicit = None
        opname = token
        for sep in (".", ":"):
            if sep in token:
                pre, post = token.split(sep, 1)
                sid = _SLOT_PREFIXES.get(pre.lower())
                if sid is None:
                    raise VfcAsmError("unknown slot prefix %r" % pre, line, text)
                if sid not in self.slot_info:
                    raise VfcAsmError(
                        "slot %s is not available in the %s program" % (sid, self.program),
                        line, text)
                explicit = sid
                opname = post
                break
        cands = self.op_by_name.get(opname)
        if not cands:
            low = opname.lower()
            cands = []
            for name, defs in self.op_by_name.items():
                if name.lower() == low:
                    cands.extend(defs)
        if not cands:
            import difflib
            close = difflib.get_close_matches(
                opname, list(self.op_by_name.keys()), n=3, cutoff=0.55
            )
            hint = (" (did you mean %s?)" % ", ".join(close)) if close else ""
            raise VfcAsmError("unknown vfc opcode %r%s" % (opname, hint), line, text)
        if explicit is not None:
            kind = self.slot_info[explicit][2]
            matches = [c for c in cands if c.slot_kind == kind]
            if not matches:
                raise VfcAsmError(
                    "opcode %r belongs to %s, not slot %s" % (
                        opname, cands[0].slot_kind, explicit), line, text)
            od = matches[0]
            if od.opcode not in self.supported.get(explicit, frozenset()):
                raise VfcAsmError(
                    "opcode %s (%d) is not supported by slot %s in the %s program" %
                    (od.name, od.opcode, explicit, self.program), line, text)
            return explicit, od
        if len(cands) > 1:
            kinds = ", ".join(sorted({c.slot_kind for c in cands}))
            raise VfcAsmError(
                "opcode %r is ambiguous (%s); add a slot prefix" % (opname, kinds),
                line, text)
        return None, cands[0]

    def _choose_slot(self, bundle, od: OpDef, line: int, text: str) -> str:
        cands = _SLOT_FAMILY_CANDIDATES[od.slot_kind]
        for sid in cands:
            if sid not in self.slot_info:
                continue
            if od.opcode not in self.supported.get(sid, frozenset()):
                continue
            if self._slot_occupied(bundle, sid):
                continue
            if not self._slot_conflict_free(bundle, sid):
                continue
            return sid
        supported = [
            s for s in cands
            if s in self.slot_info and od.opcode in self.supported.get(s, frozenset())
        ]
        if not supported:
            raise VfcAsmError(
                "opcode %s (%d) has no encoder slot in the %s program for %s" %
                (od.name, od.opcode, self.program, od.slot_kind), line, text)
        raise VfcAsmError(
            "no free %s slot for %s (tried %s)" % (
                od.slot_kind, od.name, ", ".join(supported)), line, text)

    def _apply_fields(self, target, fdefs: Dict[str, FieldDef],
                      assignments: List[Tuple[str, str]],
                      line: int, text: str, vector_y: bool = False,
                      allowed_extra: Optional[Dict[str, FieldDef]] = None) -> None:
        if allowed_extra:
            fdefs = dict(fdefs)
            fdefs.update(allowed_extra)
        if vector_y and "y" in [k for k, _ in assignments]:
            if any(k in ("y_src", "y_vreg") for k, _ in assignments):
                raise VfcAsmError("use either y=... or y_src=/y_vreg=, not both", line, text)
            vals = [v for k, v in assignments if k == "y"]
            if len(vals) != 1:
                raise VfcAsmError("y specified more than once", line, text)
            y_text = vals[0]
            ysrc_def = fdefs.get("y_src")
            yvreg_def = fdefs.get("y_vreg")
            if ysrc_def is None or yvreg_def is None:
                raise VfcAsmError("this opcode has no y operand", line, text)
            try:
                int(y_text, 0)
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
                raise VfcAsmError(
                    "unknown field %r for %s" % (key, target.DESCRIPTOR.name), line, text)
            fdef = fdefs[key]
            parsed = self.parse_field_value(fdef, val)
            try:
                setattr(target, key, parsed)
            except Exception as exc:
                raise VfcAsmError("cannot set %s=%r: %s" % (key, val, exc), line, text)

    @staticmethod
    def _tok_assignments(tokens: Sequence[str], line: int, text: str) -> List[Tuple[str, str]]:
        assignments: List[Tuple[str, str]] = []
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                key = key.strip()
                val = val.strip()
                if not key or not val:
                    raise VfcAsmError("bad field assignment %r" % tok, line, text)
                assignments.append((key, val))
            else:
                raise VfcAsmError("expected field=value, got %r" % tok, line, text)
        return assignments

    def _parse_instruction(self, bundle, segment: str, line: int, source_line: str) -> None:
        s = re.sub(r"\s*=\s*", "=", segment.strip())
        toks = [t for t in re.split(r"[\s,]+", s) if t]
        if not toks:
            return
        head = toks[0]
        rest = toks[1:]
        low_head = head.lower()
        if low_head in ("imm", "immediates", "immediate", "imms",
                        "vscalar", "vector_scalar", "vsc", "vs", "vs_sideband"):
            sid = _SLOT_PREFIXES[low_head]
            if self._slot_occupied(bundle, sid):
                raise VfcAsmError("slot %s is already used in this bundle" % sid, line, source_line)
            msg = self._slot_message(bundle, sid, line, source_line)
            fdefs = self.all_field_defs[self.slot_info[sid][2]]
            assignments = self._tok_assignments(rest, line, source_line)
            self._apply_fields(msg, fdefs, assignments, line, source_line)
            msg.SetInParent()
            return
        if low_head.startswith(".raw"):
            raise VfcAsmError(".raw is a whole-bundle directive, not an instruction", line, source_line)
        explicit, od = self._lookup_op(head, line, source_line)
        sid = explicit if explicit is not None else self._choose_slot(bundle, od, line, source_line)
        if self._slot_occupied(bundle, sid):
            raise VfcAsmError("slot %s is already used in this bundle" % sid, line, source_line)
        msg = self._slot_message(bundle, sid, line, source_line)
        assignments = self._tok_assignments(rest, line, source_line)
        op_fdefs = {f.name: f for f in od.fields}
        env_fdefs = self.all_field_defs[od.slot_kind]
        op_assign: List[Tuple[str, str]] = []
        env_assign: List[Tuple[str, str]] = []
        for key, val in assignments:
            canon = _ENVELOPE_ALIASES.get(key, key)
            if key == "y" and od.slot_kind == "SparseCoreTecVectorAlu":
                op_assign.append((key, val))
            elif key in op_fdefs:
                op_assign.append((key, val))
            elif canon in env_fdefs:
                env_assign.append((key, val))
            else:
                op_assign.append((key, val))
        # default predication in the VFC descriptors is 14 (ALWAYS).  Set it
        # explicitly so the message is self-contained in every protobuf mode.
        if "predication" in env_fdefs and "predication" not in [
            _ENVELOPE_ALIASES.get(k, k) for k, _ in env_assign
        ]:
            msg.predication = 14
        opmsg = getattr(msg, od.name)
        opmsg.SetInParent()
        vector_y = (
            od.slot_kind == "SparseCoreTecVectorAlu"
            and "y_src" in op_fdefs and "y_vreg" in op_fdefs
        )
        self._apply_fields(opmsg, op_fdefs, op_assign, line, source_line, vector_y=vector_y)
        if env_assign:
            self._apply_fields(msg, env_fdefs, env_assign, line, source_line)

    def _parse_raw(self, text: str, line: int) -> bytes:
        rest = text[len(".raw"):].strip()
        hexstr = re.sub(r"[\s,_]", "", rest)
        if len(hexstr) != self.record_bytes * 2:
            raise VfcAsmError(
                ".raw needs exactly %d hex digits (one %d-byte %s bundle), got %d" %
                (self.record_bytes * 2, self.record_bytes, self.program, len(hexstr)),
                line, text)
        try:
            data = bytes.fromhex(hexstr)
        except ValueError as exc:
            raise VfcAsmError("bad .raw hex: %s" % exc, line, text)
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
                        raise VfcAsmError("unmatched '}'", lineno, raw_line)
                    if pending.startswith("."):
                        if pending.lower().startswith(".raw"):
                            items.append(("raw", self._parse_raw(pending, lineno)))
                            pending = ""
                            continue
                        raise VfcAsmError("unknown directive %r" % pending, lineno, raw_line)
                    segments = [s for s in pending.split(";") if s.strip()]
                    bundle = self.Bundle()
                    for seg in segments:
                        self._parse_segment(bundle, seg, lineno, raw_line)
                    items.append(("proto", bundle))
                    pending = ""
                else:
                    if pending.startswith("{"):
                        raise VfcAsmError("nested '{' is not allowed", lineno, raw_line)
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
                            if pending.startswith("{"):
                                in_block = True
                                block_bundle = self.Bundle()
                                block_line = lineno
                                block_source = raw_line
                                pending = pending[1:]
                                continue
                            raise VfcAsmError(
                                "unexpected text after '}': %r" % pending, lineno, raw_line)
                        continue
                    for seg in [s for s in pending.split(";") if s.strip()]:
                        self._parse_segment(block_bundle, seg, lineno, raw_line)
                    pending = ""
        if in_block:
            raise VfcAsmError("unterminated '{' block starting at line %d" % block_line,
                              block_line, block_source)
        return items

    def assemble_bundles(self, text: str) -> bytes:
        """Assemble source text and return concatenated root DMA records."""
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
                out.extend(obj)
            else:
                proto_run.append(obj)
        flush()
        return bytes(out)

    assemble = assemble_bundles


def _slot_submsg(bundle, rt: VfcRuntime, slot: str):
    bfield, subfield, _ = rt.slot_info[slot]
    msg = getattr(bundle, bfield)
    if subfield:
        msg = getattr(msg, subfield)
    return msg


def format_ops(runtime: VfcRuntime, slot_filter: Optional[str] = None,
               all_ops: bool = False) -> str:
    """Human-readable list of VFC opcodes and fields."""
    wanted = slot_filter.lower() if slot_filter else None
    ops = runtime.full_op_defs if all_ops else runtime.op_defs
    short_names = {
        "SparseCoreScalarAlu": "scalaralu",
        "SparseCoreScalarMisc": "scalarmisc",
        "SparseCoreStream": "stream",
        "SparseCoreDma": "dma",
        "SparseCoreTecDma": "tecdma",
        "SparseCoreTecVectorAlu": "vectoralu",
        "SparseCoreTecVectorExtended": "vectorextended",
        "SparseCoreTecVectorLoad": "vectorload",
        "SparseCoreTecVectorStore": "vectorstore",
        "SparseCoreTecVectorResult": "vectorresult",
        "SparseCoreImmediates": "immediates",
        "SparseCoreVectorScalar": "vectorscalar",
    }
    out = []
    for od in ops:
        if wanted:
            kind = od.slot_kind.lower()
            short = short_names.get(od.slot_kind, kind)
            if wanted not in kind and wanted not in short:
                continue
        fields = []
        for f in od.fields:
            if f.type == "enum":
                fields.append("%s:%s" % (f.name, f.enum_name))
            else:
                fields.append("%s:%s" % (f.name, f.type))
        out.append("%-26s %3d %-48s %s" % (
            od.slot_kind.replace("SparseCore", ""), od.opcode, od.name,
            ", ".join(fields) if fields else "-"))
    return "\n".join(out)


def _sample_assignments(od: OpDef) -> List[Tuple[str, str]]:
    """Small in-range values for every operand of an instruction variant."""
    out = []
    for i, f in enumerate(od.fields):
        if f.type == "bool":
            text = "true"
        elif f.type == "uint32":
            # Small values fit every operand field width; larger operands are
            # covered by explicit tests.
            text = str(1 + (i % 3))
        else:
            nums = sorted((f.enum_by_value or {}).keys())
            val = 1 if 1 in nums else (nums[0] if nums else 0)
            text = str(val)
        out.append((f.name, text))
    return out


def _known_halt_images() -> Dict[str, str]:
    # Native encode of a single bundle with scalar_alu.scalar_alu_0.halt.
    return {
        "scs": (
            "00000000000000000000000000000000"
            "e00100000f0000700000000000000000"
        ),
        "tac": (
            "00000000000000000000000000000000"
            "e00100000f0000700000000000000000"
            "00000000000000000000000000000000"
            "00000000000000000000000000000000"
        ),
        "tec": (
            "00000000000000000000000000000000"
            "e00100000f0000700000000000000080"
            "0700f000000000780000000078000000"
            "80070000007800000080070000000000"
        ),
    }


def _selftest(lib_path: Optional[str] = None, descriptor_path: Optional[str] = None) -> int:
    rts = {p: VfcRuntime(lib_path, descriptor_path, program=p)
           for p in ("scs", "tac", "tec")}
    rt0 = rts["scs"]
    print("libtpu %s base=%#x descriptors=%s" % (
        rt0.version, rt0.base, rt0.descriptor_path))
    for p, rt in rts.items():
        print("root %-3s record=%d bytes (payload=%d, chunks=%d/%d) variants=%d encoder=%s" % (
            p, rt.record_bytes, rt.bytes_per_bundle,
            rt.bundles_per_dma_chunk, rt.bytes_per_dma_chunk,
            len(rt.op_defs), rt.info["encoder"]))
    assert len(rt0.full_op_defs) == 416, len(rt0.full_op_defs)
    # Verify the native codec getters agree with the static root table.
    for p, rt in rts.items():
        assert rt._get_bytes_per_bundle(rt._codec) == rt.bytes_per_bundle
        assert rt._get_bytes_per_dma_chunk(rt._codec) == rt.bytes_per_dma_chunk
        assert rt._get_bundles_per_dma_chunk(rt._codec) == rt.bundles_per_dma_chunk
    print("full VFC union: 416 variants across 12 slot kinds")

    # Known native halt records for every root.
    known = _known_halt_images()
    for p, rt in rts.items():
        got = rt.assemble("s0.halt\n")
        want = bytes.fromhex(known[p])
        assert len(got) == rt.record_bytes, (p, len(got), rt.record_bytes)
        if got != want:
            print("%s halt got : %s" % (p, got.hex()))
            print("%s halt want: %s" % (p, want.hex()))
            raise SystemExit("known %s halt record mismatch" % p)
    print("known halt records match native encoder for scs/tac/tec")

    # Encode and decode every legal (slot, op) combination in every root.
    expected_full = {
        (od.slot_kind, od.opcode, od.name) for od in rt0.full_op_defs
    }
    global_variants = set()
    order = list(_SLOT_ORDER.keys())
    for p, rt in rts.items():
        lines = []
        expect = []
        for slot in order:
            if slot not in rt.slot_info:
                continue
            kind = rt.slot_info[slot][2]
            for od in rt.op_by_slot[kind]:
                if od.opcode not in rt.supported.get(slot, frozenset()):
                    continue
                lines.append("%s.%s" % (slot, od.name))
                expect.append((slot, od))
        data = rt.assemble("\n".join(lines))
        assert len(data) == len(expect) * rt.record_bytes, (
            p, len(data), len(expect), rt.record_bytes)
        prog = rt.decode_bundles(data)
        assert len(prog.bundles) == len(expect), (p, len(prog.bundles), len(expect))
        root_variants = set()
        for bundle, (slot, od) in zip(prog.bundles, expect):
            sub = _slot_submsg(bundle, rt, slot)
            got_name = sub.WhichOneof("inst")
            if got_name != od.name:
                raise SystemExit(
                    "%s slot %s opcode %d: decoded %r, expected %r" %
                    (p, slot, od.opcode, got_name, od.name))
            root_variants.add((od.slot_kind, od.opcode, od.name))
            global_variants.add((od.slot_kind, od.opcode, od.name))
        print("root %-3s: encoded+decoded %d slot/op encodings, %d schema variants" % (
            p, len(expect), len(root_variants)))
    missing = expected_full - global_variants
    assert not missing, "variants not covered by any root: %r" % sorted(missing)[:8]
    assert len(global_variants) == 416, len(global_variants)
    print("all 416 VFC variants covered and round-tripped through native decode")

    # Field-level round-trip for representative instructions in every slot
    # (all roots), and for the two sideband slots.
    for p, rt in rts.items():
        for slot in order:
            if slot not in rt.slot_info:
                continue
            kind = rt.slot_info[slot][2]
            if slot in ("imm", "vscalar"):
                if slot == "imm":
                    # imm_0/imm_1 are 19-bit immediate fields in the native
                    # encoder; use values that fit without truncation.
                    assigns = [("imm_0", "0x1234"), ("imm_1", "0x2345")]
                else:
                    assigns = [("vs0", "1"), ("vs1", "2"), ("vs2", "3"),
                               ("vs3", "4"), ("vs0_used", "true")]
                src = "%s %s" % (slot, " ".join("%s=%s" % kv for kv in assigns))
                data = rt.assemble(src + "\n")
                prog = rt.decode_bundles(data)
                sub = _slot_submsg(prog.bundles[0], rt, slot)
                for k, v in assigns:
                    fdef = rt.all_field_defs[kind][k]
                    want = rt.parse_field_value(fdef, v)
                    got = getattr(sub, k)
                    assert got == want, (p, slot, k, got, want)
                continue
            candidates = [
                od for od in rt.op_by_slot[kind]
                if od.fields and od.opcode in rt.supported.get(slot, frozenset())
            ]
            if not candidates:
                continue
            od = max(candidates, key=lambda o: (len(o.fields), -o.opcode))
            assigns = _sample_assignments(od)
            src = "%s.%s %s" % (
                slot, od.name, " ".join("%s=%s" % kv for kv in assigns))
            data = rt.assemble(src + "\n")
            assert len(data) == rt.record_bytes
            prog = rt.decode_bundles(data)
            sub = _slot_submsg(prog.bundles[0], rt, slot)
            assert sub.WhichOneof("inst") == od.name, (p, slot, od.name)
            opmsg = getattr(sub, od.name)
            for k, v in assigns:
                fdef = next(f for f in od.fields if f.name == k)
                want = rt.parse_field_value(fdef, v)
                got = getattr(opmsg, k)
                assert got == want, (p, slot, od.name, k, got, want)
    print("representative operand round-trip passed for every slot in every root")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Assemble Viperfish/vfc SparseCore .s files via libtpu.so's real encoder.",
        epilog="One source line = one bundle; use ';' or { ... } for parallel slots. "
               "See the module docstring for syntax and per-root record sizes.",
    )
    ap.add_argument("input", nargs="?", help="assembly file, or - for stdin (omit with --list-ops/--selftest)")
    ap.add_argument("-o", "--output", help="output file (default: print hex to stdout)")
    ap.add_argument("--program", choices=("scs", "tac", "tec"), default=None,
                    help="VFC program root (default: scs for assembling; all roots for selftest; "
                         "all 416 ops for --list-ops unless --program is given)")
    ap.add_argument("--format", choices=("bin", "hex", "proto"), default=None,
                    help="output format (default: bin with -o, hex without; "
                         "proto = root Program wire bytes)")
    ap.add_argument("--lib", default=None, help="libtpu.so path (default: $LIBTPU or wheel path)")
    ap.add_argument("--descriptors", default=DEFAULT_DESCRIPTORS,
                    help="vfc_descriptors.pb path (default: checked-in extract)")
    ap.add_argument("--list-ops", nargs="?", const="", metavar="SLOT",
                    help="list VFC opcodes (optionally filter by slot name)")
    ap.add_argument("--selftest", action="store_true",
                    help="run native encoder/decoder self-test for all roots and all 416 variants")
    args = ap.parse_args(argv)

    if args.selftest:
        try:
            return _selftest(args.lib, args.descriptors)
        except Exception as exc:
            print("vfcasm: selftest: %s" % exc, file=sys.stderr)
            return 2

    program = args.program or "scs"
    try:
        rt = VfcRuntime(args.lib, args.descriptors, program=program)
    except Exception as exc:
        print("vfcasm: %s" % exc, file=sys.stderr)
        return 2

    if args.list_ops is not None:
        print(format_ops(rt, args.list_ops or None, all_ops=(args.program is None)))
        return 0
    if not args.input:
        ap.error("input file required (or use --list-ops/--selftest)")

    if args.input == "-":
        src = sys.stdin.read()
    else:
        try:
            with open(args.input, "r", encoding="utf-8") as f:
                src = f.read()
        except OSError as exc:
            print("vfcasm: %s" % exc, file=sys.stderr)
            return 2
    try:
        items = rt.parse_text(src)
        if args.format == "proto":
            prog = rt.Program()
            for kind, obj in items:
                if kind != "proto":
                    raise VfcAsmError("--format proto cannot include .raw directives")
                prog.bundles.add().CopyFrom(obj)
            data = prog.SerializeToString()
        else:
            data = rt.assemble_bundles(src)
    except VfcAsmError as exc:
        print("vfcasm: %s" % exc, file=sys.stderr)
        return 1
    except VfcRuntimeError as exc:
        print("vfcasm: %s" % exc, file=sys.stderr)
        return 2

    fmt = args.format or ("bin" if args.output else "hex")
    if fmt == "hex":
        text = "\n".join(data[i:i + rt.record_bytes].hex()
                         for i in range(0, len(data), rt.record_bytes))
        if text:
            print(text)
    else:
        if args.output:
            try:
                with open(args.output, "wb") as f:
                    f.write(data)
            except OSError as exc:
                print("vfcasm: %s" % exc, file=sys.stderr)
                return 2
        else:
            sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
