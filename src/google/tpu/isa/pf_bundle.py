#!/usr/bin/env python3
"""Real Pufferfish (pxc) bundle packing via libtpu's own bundle codec.

`pfisa_runtime.Lib.encode()` encodes ONE slot instruction into a 51-byte
buffer. This module goes one level up: it builds a `TensorCoreBundle` message
with up to twelve slot instructions and calls

    pufferfish::isa::EncoderPfTensorCore::EncodeBundleInternal

which is the same function libtpu uses for a compiled program. The result is a
51-byte bundle with the real check byte and the real inter-slot bit packing --
no guessing at bit ranges.

Calling convention (libtpu 0.0.54, recovered from 0x126c27f0):

    StatusOr<vector<uint8_t>>* sret | EncoderPfTensorCore* self | TensorCoreBundle* b

The StatusOr layout on success is `{1, data, size, capacity}` at +0/+8/+0x10/
+0x18. The returned vector is owned by libtpu; this module copies it and lets
the process reclaim the rest.

Slot order and bundle field offsets are the proto field numbers of
`asic_sw.deepsea.pxc.isa.TensorCoreBundle` (field 1 -> +0x18, +8 per field).
"""
import ctypes
import os
import struct

from pfisa_runtime import Lib, BUNDLE

# libtpu 0.0.54 addresses (see HANDOFF.md). Re-extract with pfisa_extract.py
# and update if the wheel changes.
ENC_CTOR = 0x11561DA0
BUNDLE_CTOR = 0x12946A80
ENCODE_BUNDLE = 0x126C27F0
ENCODE_PROGRAM_HBM = 0x126C28E0
DECODE_PROGRAM = 0x12680560

# TensorCoreBundle proto field number -> in-memory message offset.
SLOT_FIELDS = {
    "Scalar0":          (1, 0x18),
    "Scalar1":          (2, 0x20),
    "VectorAlu0":       (3, 0x28),
    "VectorAlu1":       (4, 0x30),
    "VectorStore":      (5, 0x38),
    "VectorLoad":       (6, 0x40),
    "CmemLoad":         (7, 0x48),
    "VectorExtended0":  (8, 0x50),
    "VectorExtended1":  (9, 0x58),
    "VectorResult0":    (10, 0x60),
    "VectorResult1":    (11, 0x68),
    "Misc":             (12, 0x70),
}


def _addr(buf):
    return ctypes.addressof(buf)


def _u64(buf, off):
    return struct.unpack_from("<Q", bytes(buf), off)[0]


def _w64(buf, off, val):
    struct.pack_into("<Q", buf, off, val)


class Bundle:
    """One TensorCoreBundle plus the slot messages it points at."""

    __slots__ = ("obj", "keep", "bytes", "parts")

    def __init__(self, obj, keep, parts, data):
        self.obj = obj
        self.keep = keep
        self.parts = parts
        self.bytes = data


class Bundler:
    def __init__(self, lib=None):
        self.lib = lib or Lib()
        self._enc = (ctypes.c_ubyte * 0x100)()
        ctor = self._fn(ENC_CTOR, None, ctypes.c_void_p)
        ctor(self._enc)

    def _fn(self, vaddr, restype, *args):
        return ctypes.CFUNCTYPE(restype, *args)(self.lib.base + vaddr)

    def _slot(self, case, values, mask=None):
        """Build the operand-block form the slot encoders consume.

        `mask` is the operand-presence mask; it defaults to all operands
        present, which is wrong for immediate forms (see pf_emit).
        """
        t = (ctypes.c_ubyte * 0x200)()
        ops = (ctypes.c_ubyte * 0x100)()
        struct.pack_into("<Q", t, 0x48, _addr(ops))
        struct.pack_into("<I", t, 0x50, case & 0xFFFFFFFF)
        # proto field 1 `predication` defaults to PREDICATION_ALWAYS (15).
        # libtpu's generated message has that default; a zeroed message would
        # emit PREDICATION_PREG0_IS_1 (0) and the instruction would not run
        # unconditionally. Recovered by matching the wire path byte-for-byte.
        struct.pack_into("<I", t, 0x1c, 15)
        if mask is None:
            mask = (1 << len(values)) - 1
        struct.pack_into("<I", ops, 0x10, mask & 0xFFFFFFFF)
        for i, v in enumerate(values):
            struct.pack_into("<I", ops, 0x18 + 4 * i, v & 0xFFFFFFFF)
        return t, ops

    def make(self, parts):
        """parts: iterable of (slot_name, case, [values]) or
        (slot_name, case, [values], mask).

        Only one instruction per slot is allowed; a slot may not appear twice.
        """
        bun = (ctypes.c_ubyte * 0x200)()
        ctor = self._fn(BUNDLE_CTOR, None, ctypes.c_void_p, ctypes.c_void_p)
        ctor(bun, None)
        keep = []
        has = 0
        seen = set()
        parts = [p if len(p) == 4 else (p[0], p[1], p[2], None)
                 for p in parts]
        for slot, case, values, mask in parts:
            if slot not in SLOT_FIELDS:
                raise KeyError("unknown pxc slot %r" % (slot,))
            if slot in seen:
                raise ValueError("slot %s used twice in one bundle" % slot)
            seen.add(slot)
            field, off = SLOT_FIELDS[slot]
            t, ops = self._slot(case, values, mask)
            keep += [t, ops]
            _w64(bun, off, _addr(t))
            has |= 1 << (field - 1)
        _w64(bun, 0x10, has)

        sret = (ctypes.c_ubyte * 0x40)()
        enc = self._fn(ENCODE_BUNDLE, ctypes.c_void_p, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.c_void_p)
        enc(sret, self._enc, bun)
        status = _u64(sret, 0)
        size = _u64(sret, 0x10)
        if status != 1 or size != BUNDLE:
            raise RuntimeError("pxc bundle encode failed (status=%#x, size=%d)"
                               % (status, size))
        data = ctypes.string_at(_u64(sret, 8), size)
        return Bundle(bun, keep, parts, data)

    def encode(self, parts):
        return self.make(parts).bytes

    def halt(self):
        return self.make([("Scalar0", 6, [])])


if __name__ == "__main__":
    b = Bundler()
    one = b.encode([("VectorAlu0", 6, [1, 2, 3])])
    print("vadd            ", one.hex())
    mixed = b.encode([("VectorAlu0", 6, [1, 2, 3]),
                      ("VectorAlu1", 30, [4, 5, 6]),
                      ("Scalar0", 6, [])])
    print("vadd+vshll+halt ", mixed.hex())
