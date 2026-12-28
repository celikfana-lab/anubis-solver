#!/usr/bin/env python3
"""Decode/encode vfc SparseCore body records through libtpu's native codec.

This is the inverse of vfcasm.VfcRuntime.encode_program_bundles:
  body bytes -> tpu::DecodeProgram -> MessageLite::SerializeAsString
             -> Python SparseCore{Scs,Tac,Tec}Program proto
and back with the real encoder.  Each program root has its own record size
(32 bytes for SCS, 64 for TAC/TEC); the VfcRuntime carries the native codec.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISA = os.path.normpath(os.path.join(HERE, "..", "isa"))
if ISA not in sys.path:
    sys.path.insert(0, ISA)

from vfcasm import RECORD_BYTES, VfcRuntime  # noqa: E402


def decode_body(rt: VfcRuntime, data: bytes):
    """Decode raw root DMA records into an rt.Program protobuf message."""
    if len(data) % rt.record_bytes:
        raise ValueError(
            "%s body is not a multiple of %d bytes" % (rt.program, rt.record_bytes)
        )
    return rt.decode_bundles(data)


def encode_body(rt: VfcRuntime, prog) -> bytes:
    """Encode an rt.Program protobuf back into root DMA records."""
    return rt.encode_program_bundles(list(prog.bundles))


__all__ = ["RECORD_BYTES", "VfcRuntime", "decode_body", "encode_body"]
