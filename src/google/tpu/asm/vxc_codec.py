#!/usr/bin/env python3
"""Decode/encode vxc 64-byte body records through libtpu's native decoder.

This is the inverse of vxcasm.VxcRuntime.encode_program_bundles:
  body bytes -> tpu::DecodeProgram -> MessageLite::SerializeAsString
             -> Python TensorCoreProgram proto
and back with the real encoder.
"""
from __future__ import annotations

import ctypes
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISA = os.path.normpath(os.path.join(HERE, "..", "isa"))
sys.path.insert(0, ISA)

from vxcasm import VxcRuntime  # noqa: E402

SERIALIZE_AS_STRING_RVA = 0x1402F600


def decode_body(rt: VxcRuntime, data: bytes):
    """Decode raw 64-byte records into an rt.Program protobuf message."""
    if len(data) % 64:
        raise ValueError("body is not a multiple of 64 bytes")
    fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_size_t)(rt.base + rt.addrs["decode_program"])
    sret = (ctypes.c_ubyte * 0x100)()
    buf = ctypes.create_string_buffer(data, len(data))
    fn(sret, ctypes.addressof(buf), len(data))
    if struct.unpack_from("<Q", bytes(sret), 0)[0] != 1:
        raise RuntimeError("DecodeProgram failed")
    prog_ptr = ctypes.addressof(sret) + 8
    ser = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p,
                           ctypes.c_void_p)(rt.base + SERIALIZE_AS_STRING_RVA)
    out = (ctypes.c_ubyte * 0x40)()
    ser(out, prog_ptr)
    ptr, size, _cap = struct.unpack_from("<QQQ", bytes(out), 0)
    raw = ctypes.string_at(ptr, size)
    prog = rt.Program()
    prog.ParseFromString(raw)
    return prog


def encode_body(rt: VxcRuntime, prog) -> bytes:
    return rt.encode_program_bundles(list(prog.bundles))


def extract_body(exe_path: str) -> bytes:
    """Raw instruction body from a Riegeli-serialized PJRT executable."""
    sys.path.insert(0, ISA)
    import pf_patch
    import pf_riegeli
    f = pf_patch.File(exe_path)
    ci, off, n = f.body_chunk()
    rec = pf_riegeli.records_from_chunk(
        dict(type=f.chunks[ci]["header"][24], data=f.chunks[ci]["data"],
             num_records=1))[0]
    return rec[off:off + n]


def write_patched(exe_path: str, new_body: bytes, out_path: str) -> None:
    """Replace the body in an existing executable, preserving its size."""
    sys.path.insert(0, ISA)
    import pf_patch
    import pf_riegeli
    f = pf_patch.File(exe_path)
    ci, off, n = f.body_chunk()
    rec = pf_riegeli.records_from_chunk(
        dict(type=f.chunks[ci]["header"][24], data=f.chunks[ci]["data"],
             num_records=1))[0]
    if len(new_body) != n:
        raise ValueError("body size changed: %d vs %d" % (len(new_body), n))
    rehash = pf_riegeli._hh() is not None
    if not rehash:
        raise RuntimeError("no HighwayHash implementation (need highwayhash-cffi "
                           "or pf_highway.py)")
    f.set_record(ci, rec[:off] + new_body + rec[off + n:], rehash=rehash)
    f.save(out_path)
