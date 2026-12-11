#!/usr/bin/env python3
"""Minimal protobuf wire encoder for pxc `TensorCoreProgram`, no protobuf dep.

Recovered schema (libtpu 0.0.54, `pf_descriptors` / `pfdesc.py`):

    tensorflow.TPUExecutableProto   field 1  = xla.IsaProgramProto
    xla.IsaProgramProto             field 12 = pxc TensorCoreProgram
    pxc.TensorCoreProgram           field 1  = repeated TensorCoreBundle
    pxc.TensorCoreBundle            field 1..12 = scalar0, scalar1, valu0,
                                                 valu1, vstore, vload, cmem,
                                                 vext0, vext1, vres0, vres1, misc
    pxc.TensorCoreVectorAlu0/1      field N = the oneof op, N = pfisa case
    vector ops                      vx=1, y_src=2, dest=3, y_src_vreg=4,
                                    vs0..2=5..7, imm0..5=8..13
    y_src enum                      VECTOR_Y_VREG = 0

This emits only the fields we control; libtpu fills the rest at load time.
"""
import struct

# bundle field number per slot
BUNDLE_FIELD = {
    "Scalar0": 1, "Scalar1": 2, "VectorAlu0": 3, "VectorAlu1": 4,
    "VectorStore": 5, "VectorLoad": 6, "CmemLoad": 7,
    "VectorExtended0": 8, "VectorExtended1": 9,
    "VectorResult0": 10, "VectorResult1": 11, "Misc": 12,
}

VECTOR_Y_VREG = 0


def varint(n):
    n = int(n)
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def tag(field, wire):
    return varint((field << 3) | wire)


def vint(field, value):
    return tag(field, 0) + varint(value)


def ld(field, payload):
    return tag(field, 2) + varint(len(payload)) + payload


def valu_op(case, dest, vx, vy, y_src=VECTOR_Y_VREG, **extra):
    """One VectorAlu0/1 oneof payload. `case` is the proto field number."""
    body = vint(1, vx) + vint(2, y_src) + vint(3, dest) + vint(4, vy)
    for name, value in extra.items():
        num = {"vs0": 5, "vs1": 6, "vs2": 7,
               "imm0": 8, "imm1": 9, "imm2": 10,
               "imm3": 11, "imm4": 12, "imm5": 13}[name]
        body += vint(num, value)
    return ld(case, body)


def scalar_halt():
    """Scalar0 field 6 = ScalarHalt, an empty message."""
    return ld(6, b"")


def bundle(parts):
    """parts: iterable of (slot_name, slot_message_bytes)."""
    out = bytearray()
    for slot, msg in parts:
        out += ld(BUNDLE_FIELD[slot], msg)
    return bytes(out)


def bundle_valu(case, dest, vx, vy, slot="VectorAlu0", **extra):
    return bundle([(slot, valu_op(case, dest, vx, vy, **extra))])


def bundle_halt():
    return bundle([("Scalar0", scalar_halt())])


def program(bundles):
    """Serialize a pxc TensorCoreProgram payload."""
    return b"".join(ld(1, b) for b in bundles)


# Proto field numbers per VectorAlu0/1 oneof case. Binary/shift/compare ops
# share the tensorcore_vector_alu_0.proto layout; vector_move (case 17) has no
# vx and numbers its fields one lower.
_ALU_FIELDS = dict(vx=1, y_src=2, dest=3, y_src_vreg=4,
                   vs0=5, vs1=6, vs2=7, imm0=8, imm1=9,
                   imm2=10, imm3=11, imm4=12, imm5=13)
_MOVE_FIELDS = dict(y_src=1, dest=2, y_src_vreg=3,
                    vs0=4, vs1=5, vs2=6, imm0=7, imm1=8,
                    imm2=9, imm3=10, imm4=11, imm5=12)

VECTOR_Y_IMM1_IMM0 = 26


def alu_msg(case, dest, vx=None, y=None, vreg=None, imm=None):
    """One TensorCoreVectorAlu0/1 oneof payload for a real pxc instruction.

    `y` is either a vreg (register form) or an int (immediate form). `imm` is
    the 32-bit immediate when the immediate form is used. `case` is the proto
    oneof field number (pfisa case).
    """
    F = _MOVE_FIELDS if case == 17 else _ALU_FIELDS
    body = vint(F["dest"], dest)
    if case != 17 and vx is not None:
        body += vint(F["vx"], vx)
    if imm is not None:
        body += vint(F["y_src"], VECTOR_Y_IMM1_IMM0)
        body += vint(F["imm0"], imm & 0xFFFF)
        body += vint(F["imm1"], (imm >> 16) & 0xFFFF)
    else:
        body += vint(F["y_src"], VECTOR_Y_VREG)
        body += vint(F["y_src_vreg"], y if y is not None else vreg)
    return ld(case, body)


def alu_bundle(slot, case, dest, vx=None, y=None, vreg=None, imm=None):
    msg = alu_msg(case, dest, vx=vx, y=y, vreg=vreg, imm=imm)
    return bundle([(slot, msg)])


def vmsk_bundle(case, src1, dest, src2=None):
    """TensorCoreMisc mask ALU: and/or/negate (cases 18/19/17)."""
    body = vint(1, src1) + vint(2, dest)
    if src2 is not None:
        body += vint(3, src2)
    return bundle([("Misc", ld(case, body))])


def vadd_program(n, vx=2, vy=3):
    """n vadd bundles, for the first on-silicon loader test."""
    return program([bundle_valu(6, i % 30 + 1, vx, vy) for i in range(n)])


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vadd", type=int, metavar="N",
                    help="write N vadd bundles")
    ap.add_argument("--halt", type=int, metavar="N",
                    help="write N halt bundles")
    ap.add_argument("--out", help="output file")
    args = ap.parse_args()
    if args.vadd:
        data = vadd_program(args.vadd)
    elif args.halt:
        data = program([bundle_halt()] * args.halt)
    else:
        data = vadd_program(2)
        want = ("0a0c1a0a32080802100018012003"
                "0a0c1a0a32080802100018022003")
        if not data.hex().startswith(want):
            raise SystemExit("wire self-check failed: " + data.hex())
        print(data.hex())
        print("ok")
        raise SystemExit(0)
    if args.out:
        open(args.out, "wb").write(data)
        print("wrote %s (%d bytes)" % (args.out, len(data)))
    else:
        import sys
        sys.stdout.buffer.write(data)
