#!/usr/bin/env python3
"""Inspect and patch a serialized TPU executable, without protobuf.

The serialized form is `tensorflow.TPUExecutableProto`:

    field 1  isa_program : xla.IsaProgramProto
    xla.IsaProgramProto
      field 12  pufferfish_tensorcore_program : pxc.TensorCoreProgram
      field 19  pufferfish_barnacore_sequencer_program
      field 21  pufferfish_barna_core_channel_program
      field  3  loadable_segments
      field  4  uninitialized_segments
      ...

We only touch field 12: the tensor-core bundle list. Everything else -- the
sequencer, channel program, segment table, memory allocator metadata -- is
copied byte-for-byte. That is the template-patch loader described in
`HANDOFF.md` section 7.

The bundle count must stay the same, because the sequencer/channel programs
address bundles by number. `inspect` prints it; `pad_to` can grow a program
with `halt` bundles to match.

No protobuf dependency: a tiny wire parser preserves every unknown field.
"""
import argparse
import sys

import pf_wire


class Field:
    __slots__ = ("number", "wire", "start", "end", "value")

    def __init__(self, number, wire, start, end, value):
        self.number = number
        self.wire = wire
        self.start = start
        self.end = end
        self.value = value

    def __repr__(self):
        if self.wire == 2:
            return "Field(%d, bytes[%d])" % (self.number, len(self.value))
        return "Field(%d, wire=%d, %r)" % (self.number, self.wire, self.value)


def _varint(buf, p):
    v = 0
    s = 0
    while True:
        if p >= len(buf):
            raise ValueError("truncated varint")
        b = buf[p]
        p += 1
        v |= (b & 0x7F) << s
        if not b & 0x80:
            return v, p
        s += 7
        if s > 63:
            raise ValueError("varint too long")


def fields(buf):
    """Iterate top-level protobuf fields, preserving raw byte ranges."""
    buf = bytes(buf)
    p = 0
    out = []
    while p < len(buf):
        start = p
        key, p = _varint(buf, p)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise ValueError("field 0 at %d" % start)
        if wire == 0:
            val, p = _varint(buf, p)
        elif wire == 1:
            val = buf[p:p + 8]
            p += 8
        elif wire == 2:
            n, p = _varint(buf, p)
            val = buf[p:p + n]
            if len(val) != n:
                raise ValueError("truncated field %d" % number)
            p += n
        elif wire == 5:
            val = buf[p:p + 4]
            p += 4
        else:
            raise ValueError("unsupported wire type %d" % wire)
        out.append(Field(number, wire, start, p, val))
    return out


def first(buf, number):
    for f in fields(buf):
        if f.number == number:
            return f
    return None


def all_of(buf, number):
    return [f for f in fields(buf) if f.number == number]


def replace_ld(buf, number, payload):
    """Replace the first length-delimited field `number`, preserving the rest."""
    buf = bytes(buf)
    fs = fields(buf)
    hit = False
    out = bytearray()
    for f in fs:
        if f.number == number and f.wire == 2 and not hit:
            out += pf_wire.ld(number, payload)
            hit = True
        else:
            out += buf[f.start:f.end]
    if not hit:
        out += pf_wire.ld(number, payload)
    return bytes(out)


def count_bundles(program_bytes):
    """Number of repeated field 1 entries in a pxc TensorCoreProgram."""
    n = 0
    for f in fields(program_bytes):
        if f.number == 1 and f.wire == 2:
            n += 1
    return n


def inspect(template):
    tfs = fields(template)
    print("executable: %d bytes, %d fields" % (len(template), len(tfs)))
    for f in tfs:
        print("  field %-3d wire %d  %6d bytes" %
              (f.number, f.wire, f.end - f.start))
    isa = first(template, 1)
    if isa is None or isa.wire != 2:
        print("!! no field 1 (isa_program); this may be a split/compact form")
        return False
    print("\nisa_program: %d bytes" % len(isa.value))
    seq = None
    for f in fields(isa.value):
        names = {2: "deepsea_program", 3: "loadable_segments",
                 4: "uninitialized_segments", 12: "pufferfish_tensorcore",
                 14: "core_type", 19: "barnacore_sequencer",
                 21: "barnacore_channel", 22: "viperfish_tensorcore",
                 25: "ghostlite_tensorcore", 29: "gfc_tensorcore",
                 42: "program_name"}
        label = names.get(f.number, "")
        print("  field %-3d %-22s %6d bytes" %
              (f.number, label, f.end - f.start))
        if f.number == 19:
            seq = f
    tc = first(isa.value, 12)
    if tc is None:
        print("!! no field 12 (pufferfish_tensorcore_program)")
        print("   (a compact/split executable may store it elsewhere)")
        return False
    n = count_bundles(tc.value)
    print("\npufferfish tensor core: %d bytes, %d bundles" %
          (len(tc.value), n))
    for f in fields(tc.value)[:20]:
        print("  program field %d: %d bytes" % (f.number, len(f.value)))
    if seq is not None:
        print("sequencer: %d bytes (kept as-is)" % len(seq.value))
    return True


def patch(template, program_bytes):
    """Replace isa_program.pufferfish_tensorcore_program with `program_bytes`."""
    isa = first(template, 1)
    if isa is None or isa.wire != 2:
        raise ValueError("template has no field 1 isa_program")
    old = first(isa.value, 12)
    if old is None:
        raise ValueError("template has no field 12 pufferfish_tensorcore")
    old_n = count_bundles(old.value)
    new_n = count_bundles(program_bytes)
    if old_n != new_n:
        raise ValueError(
            "bundle count mismatch: template has %d, program has %d; "
            "pad the program with halt bundles" % (old_n, new_n))
    new_isa = replace_ld(isa.value, 12, program_bytes)
    return replace_ld(template, 1, new_isa)


def pad_to(program_bytes, n, halt_bundle=None):
    """Grow a pxc program to exactly n bundles with halt bundles."""
    have = count_bundles(program_bytes)
    if have > n:
        raise ValueError("program already has %d > %d bundles" % (have, n))
    if halt_bundle is None:
        halt_bundle = pf_wire.bundle_halt()
    return program_bytes + pf_wire.program([halt_bundle] * (n - have))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("template", help="serialized TPU executable")
    ap.add_argument("--program", help="pxc TensorCoreProgram wire bytes")
    ap.add_argument("--out", help="patched executable")
    ap.add_argument("--pad-to", type=int, metavar="N",
                    help="pad --program with halt bundles to N")
    ap.add_argument("--count", action="store_true",
                    help="print the template's tensor-core bundle count and exit")
    ap.add_argument("--dump-program", metavar="FILE",
                    help="write the template's field-12 TensorCoreProgram wire "
                         "bytes to FILE (disassemble with pf_disasm.py)")
    args = ap.parse_args(argv)

    data = open(args.template, "rb").read()
    if args.dump_program:
        isa = first(data, 1)
        tc = first(isa.value, 12) if isa is not None and isa.wire == 2 else None
        if tc is None:
            print("!! no field-12 tensor-core program in this template",
                  file=sys.stderr)
            return 1
        open(args.dump_program, "wb").write(tc.value)
        print("wrote %s (%d bytes, %d bundles)"
              % (args.dump_program, len(tc.value), count_bundles(tc.value)))
        return 0
    ok = inspect(data) if not args.count else False
    if args.count:
        isa = first(data, 1)
        tc = first(isa.value, 12) if isa is not None and isa.wire == 2 else None
        if tc is None:
            print("0")
            return 1
        print(count_bundles(tc.value))
        return 0
    if args.program is None:
        return 0 if ok else 1
    prog = open(args.program, "rb").read()
    if args.pad_to:
        prog = pad_to(prog, args.pad_to)
    out = patch(data, prog)
    if args.out:
        open(args.out, "wb").write(out)
        print("\nwrote %s (%d bytes)" % (args.out, len(out)))
    else:
        sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
