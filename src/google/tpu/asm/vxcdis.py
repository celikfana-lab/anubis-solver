#!/usr/bin/env python3
"""Disassemble raw 64-byte vxc TensorCore body records with libtpu's own
DecodeProgram + FormatterVf.  The body is the raw instruction image stored in
the serialized executable's DeepseaExecutableProto memory segment (field 3).

    python3 vxcdis.py body.bin --head 20
    python3 vxcdis.py body.bin --grep vector_load
"""
from __future__ import annotations

import argparse
import ctypes
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISA = os.path.normpath(os.path.join(HERE, "..", "isa"))
sys.path.insert(0, ISA)

from vxcasm import VxcRuntime  # noqa: E402

# libtpu 0.0.54 RVA of vxc::mnemonics::FormatterVf::FormatBundles
FORMAT_BUNDLES_RVA = 0x116035B0
RECORD = 64


def decode_records(data: bytes, runtime: VxcRuntime | None = None):
    """Return one formatted text string per 64-byte record."""
    if len(data) % RECORD:
        raise ValueError("body is not a multiple of 64 bytes")
    if not data:
        return []
    rt = runtime or VxcRuntime()
    fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_size_t)(rt.base + rt.addrs["decode_program"])
    sret = (ctypes.c_ubyte * 0x100)()
    buf = ctypes.create_string_buffer(data, len(data))
    fn(sret, ctypes.addressof(buf), len(data))
    status = struct.unpack_from("<Q", bytes(sret), 0)[0]
    if status != 1:
        raise RuntimeError("DecodeProgram failed: status=%#x" % status)
    prog = ctypes.addressof(sret) + 8
    fmt = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                           ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                           ctypes.c_void_p)(rt.base + FORMAT_BUNDLES_RVA)
    out = (ctypes.c_ubyte * 0x40)()
    fmt(out, None, prog, 0, None, None)
    ob = bytes(out)
    if struct.unpack_from("<Q", ob, 0)[0] != 1:
        raise RuntimeError("FormatterVf::FormatBundles failed")
    begin, count = struct.unpack_from("<QQ", ob, 8)
    lines = []
    for i in range(count):
        ptr, size, _cap = struct.unpack_from(
            "<QQQ", ctypes.string_at(begin + i * 24, 24), 0)
        lines.append(ctypes.string_at(ptr, size).decode("utf-8", "replace"))
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("body")
    ap.add_argument("--head", type=int)
    ap.add_argument("--tail", type=int)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--count", type=int)
    ap.add_argument("--grep")
    a = ap.parse_args(argv)
    lines = decode_records(open(a.body, "rb").read())
    if a.head is not None:
        a.start, a.count = 0, a.head
    elif a.tail is not None:
        a.start, a.count = max(0, len(lines) - a.tail), a.tail
    elif a.count is None:
        a.count = len(lines) - a.start
    for i in range(a.start, min(len(lines), a.start + a.count)):
        if a.grep and a.grep not in lines[i]:
            continue
        print("== record %d ==" % i)
        print(lines[i])
    return 0


if __name__ == "__main__":
    sys.exit(main())
