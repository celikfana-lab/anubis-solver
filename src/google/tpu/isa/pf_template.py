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


def _skip(buf, p, wire, number):
    """Advance past one field value; supports protobuf groups (wire 3/4)."""
    if wire == 0:
        _, p = _varint(buf, p)
        return p
    if wire == 1:
        return p + 8
    if wire == 5:
        return p + 4
    if wire == 2:
        n, p = _varint(buf, p)
        if p + n > len(buf):
            raise ValueError("truncated field %d" % number)
        return p + n
    if wire == 3:                       # start group: walk to matching end
        while True:
            if p >= len(buf):
                raise ValueError("unterminated group %d" % number)
            key, p = _varint(buf, p)
            n2, w2 = key >> 3, key & 7
            if w2 == 4:
                if n2 != number:
                    raise ValueError("group %d closed by %d" % (number, n2))
                return p
            p = _skip(buf, p, w2, n2)
    raise ValueError("unsupported wire type %d (field %d)" % (wire, number))


def fields(buf):
    """Iterate top-level protobuf fields, preserving raw byte ranges.

    Handles length-delimited, varint, fixed32/64 fields and (deprecated)
    protobuf groups, which the serialized TPU executable does contain.
    """
    buf = bytes(buf)
    p = 0
    out = []
    while p < len(buf):
        start = p
        key, p = _varint(buf, p)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise ValueError("field 0 at %d" % start)
        if wire == 4:
            raise ValueError("unexpected end-group %d at %d" % (number, start))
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
        elif wire == 3:
            q = p
            p = _skip(buf, p, 3, number)
            val = buf[q:p]
        else:
            raise ValueError("unsupported wire type %d at %d" % (wire, start))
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


_BUNDLE_TAG_BYTES = frozenset((n << 3) | 2 for n in range(1, 13))


def _looks_like_bundle(b):
    if not b or b[0] not in _BUNDLE_TAG_BYTES:
        return False
    try:
        fs = fields(b)
    except Exception:  # noqa: BLE001
        return False
    return bool(fs) and len(fs) <= 12 and all(
        1 <= f.number <= 12 and f.wire == 2 for f in fs)


def scan_for_program(data, min_bundles=32):
    """Find a TensorCoreProgram in a container we do not understand.

    The program's own wire form is `repeated field 1` where each payload is a
    TensorCoreBundle. That is a long run of `0x0a <len> <bundle>`, which is a
    strong enough signature to find it inside an opaque executable blob.
    Returns (offset, bytes) or None.
    """
    data = bytes(data)
    n = len(data)
    best = None
    i = data.find(b"\x0a")
    while i >= 0:
        p = i
        count = 0
        while count < min_bundles and p + 1 < n and data[p] == 0x0A:
            try:
                ln, q = _varint(data, p + 1)
            except ValueError:
                break
            if ln <= 0 or q + ln > n:
                break
            body = data[q:q + ln]
            if not _looks_like_bundle(body):
                break
            p = q + ln
            count += 1
        if count >= min_bundles and (best is None or p - i > best[1] - best[0]):
            # extend as far as the run goes
            while p + 1 < n and data[p] == 0x0A:
                try:
                    ln, q = _varint(data, p + 1)
                except ValueError:
                    break
                if ln <= 0 or q + ln > n or not _looks_like_bundle(data[q:q + ln]):
                    break
                p = q + ln
            best = (i, p)
            # a run found from its first byte is the longest one here; skip it
            i = data.find(b"\x0a", p)
            continue
        i = data.find(b"\x0a", i + 1)
    if best is None:
        return None
    return best[0], data[best[0]:best[1]]


def find_program(data, min_bundles=32, max_depth=3):
    """Search the container tree for a TensorCoreProgram.

    The 0.0.50 serialized executable need not put it at field 1 -> field 12;
    this walks length-delimited fields and returns the largest candidate that
    looks like `repeated TensorCoreBundle`. Returns (path, bytes) or None.
    """
    best = [None, None]

    def consider(value, path):
        try:
            fs = fields(value)
        except Exception:  # noqa: BLE001
            return False
        bundles = [f for f in fs if f.number == 1 and f.wire == 2]
        if len(bundles) >= min_bundles:
            if all(_looks_like_bundle(f.value) for f in bundles):
                if best[1] is None or len(value) > len(best[1]):
                    best[0], best[1] = path, value
                return True
        return False

    def walk(value, path, depth):
        try:
            fs = fields(value)
        except Exception:  # noqa: BLE001
            return
        for f in fs:
            if f.wire != 2:
                continue
            child = f.value
            if consider(child, path + [f.number]):
                continue
            if depth > 0 and len(child) > 8:
                walk(child, path + [f.number], depth - 1)

    walk(data, [], max_depth)
    if best[1] is not None:
        return best[0], best[1]
    hit = scan_for_program(data, min_bundles)
    if hit is not None:
        return ["scan@%d" % hit[0]], hit[1]
    return None


def standard_program(data):
    """field 1 -> field 12, or None if the blob is not that container."""
    try:
        isa = first(data, 1)
    except Exception:  # noqa: BLE001
        return None
    if isa is None or isa.wire != 2:
        return None
    try:
        tc = first(isa.value, 12)
    except Exception:  # noqa: BLE001
        return None
    if tc is None or tc.wire != 2:
        return None
    return ["1", "12"], tc.value


def resolve_program(data, min_bundles=32):
    """Standard container first, then the tree/scan fallback."""
    hit = standard_program(data)
    if hit is not None:
        return hit
    return find_program(data, min_bundles=min_bundles)


def count_bundles(program_bytes):
    """Number of repeated field 1 entries in a pxc TensorCoreProgram."""
    n = 0
    for f in fields(program_bytes):
        if f.number == 1 and f.wire == 2:
            n += 1
    return n


def inspect(template):
    try:
        tfs = fields(template)
    except Exception as e:  # noqa: BLE001
        print("container is not a plain TPUExecutableProto: %s" % e)
        hit = resolve_program(template)
        if hit is None:
            print("!! no TensorCoreProgram found by scan either")
            return False
        path, prog = hit
        print("found TensorCoreProgram at %s: %d bundles"
              % (".".join(map(str, path)), count_bundles(prog)))
        return True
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
    ap.add_argument("--diagnose", action="store_true",
                    help="print top-level fields and the first 64 bytes")
    ap.add_argument("--dump-program", metavar="FILE",
                    help="write the template's field-12 TensorCoreProgram wire "
                         "bytes to FILE (disassemble with pf_disasm.py)")
    args = ap.parse_args(argv)

    data = open(args.template, "rb").read()
    if args.diagnose:
        print("size", len(data), "head", data[:64].hex())
        try:
            for f in fields(data):
                print("  field %-3d wire %d  %8d bytes" %
                      (f.number, f.wire, len(f.value)
                       if isinstance(f.value, (bytes, bytearray)) else 0))
        except Exception as e:  # noqa: BLE001
            print("parse failed:", e)
            return 1
        return 0
    if args.dump_program:
        hit = resolve_program(data)
        if hit is None:
            print("!! no TensorCoreProgram found; run --diagnose",
                  file=sys.stderr)
            return 1
        path, prog = hit
        print("program at %s" % (".".join(map(str, path)),), file=sys.stderr)
        open(args.dump_program, "wb").write(prog)
        print("wrote %s (%d bytes, %d bundles)"
              % (args.dump_program, len(prog), count_bundles(prog)))
        return 0
    ok = inspect(data) if not args.count else False
    if args.count:
        hit = resolve_program(data)
        if hit is None:
            print("0")
            return 1
        print(count_bundles(hit[1]))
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
