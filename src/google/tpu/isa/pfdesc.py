#!/usr/bin/env python3
"""Extract embedded protobuf FileDescriptorProtos from libtpu.so.

Generated protobuf C++ keeps the serialized `FileDescriptorProto` in .rodata.
Its first field is `name` (tag 0x0a, varint length, filename), so a descriptor
can be found by searching for the filename, checking the tag/length, and
walking the top-level wire format to the message end. Dependencies are then
followed recursively and written as a `FileDescriptorSet`.

    python3 pfdesc.py --lib /path/to/libtpu.so \
        --proto platforms/asic_sw/lib/deepsea/pxc/common/isa/tensorcore_program.proto \
        --out pf_descriptors.pb

The pxc closure is 16 files / 195 KB. Use `pf_proto.py` to load it.

This needs `google.protobuf` (descriptor_pb2 only) and nothing from libtpu.
"""
import argparse
import mmap

from google.protobuf import descriptor_pb2


def read_varint(b, p):
    v = 0
    s = 0
    while p < len(b):
        c = b[p]
        p += 1
        v |= (c & 0x7F) << s
        if not c & 0x80:
            return v, p
        s += 7
        if s > 63:
            raise ValueError("varint too long")
    raise ValueError("eof")


def msg_end(b, start):
    p = start
    while p < len(b):
        if b[p] == 0:
            return p
        try:
            tag, q = read_varint(b, p)
        except ValueError:
            return p
        field, wire = tag >> 3, tag & 7
        if field == 0:
            return p
        if wire == 0:
            try:
                _, q = read_varint(b, q)
            except ValueError:
                return p
        elif wire == 1:
            q += 8
        elif wire == 2:
            try:
                ln, q = read_varint(b, q)
            except ValueError:
                return p
            q += ln
        elif wire == 5:
            q += 4
        else:
            return p
        if q > len(b):
            return p
        p = q
    return p


def find(mm, name):
    nb = name.encode()
    out = []
    i = 0
    while True:
        j = mm.find(nb, i)
        if j < 0:
            break
        for back in (2, 3):          # tag + 1- or 2-byte length
            s = j - back
            if s < 0 or mm[s] != 0x0A:
                continue
            try:
                ln, q = read_varint(mm, s + 1)
            except ValueError:
                continue
            if q == j and ln == len(nb):
                e = msg_end(mm, s)
                fdp = descriptor_pb2.FileDescriptorProto()
                try:
                    fdp.ParseFromString(bytes(mm[s:e]))
                except Exception:
                    continue
                if fdp.name == name:
                    out.append((s, e, fdp))
        i = j + 1
    return out


def extract(lib, want):
    f = open(lib, "rb")
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    todo = [want]
    seen = {}
    order = []
    while todo:
        name = todo.pop(0)
        if name in seen:
            continue
        hits = find(mm, name)
        if not hits:
            print("NOT FOUND: %s" % name)
            seen[name] = None
            continue
        s, e, fdp = hits[0]
        seen[name] = fdp
        order.append(name)
        print("%s: %d copies, first %#x..%#x (%d bytes)"
              % (name, len(hits), s, e, e - s))
        for dep in fdp.dependency:
            if dep not in seen:
                todo.append(dep)
    mm.close()
    f.close()
    out = descriptor_pb2.FileDescriptorSet()
    for name in order:
        out.file.append(seen[name])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lib", required=True, help="libtpu.so to scan")
    ap.add_argument("--proto", required=True,
                    help="root .proto name, e.g. .../tensorcore_program.proto")
    ap.add_argument("--out", default="pf_descriptors.pb")
    args = ap.parse_args(argv)
    fds = extract(args.lib, args.proto)
    data = fds.SerializeToString()
    with open(args.out, "wb") as f:
        f.write(data)
    print("wrote %s: %d files, %d bytes" % (args.out, len(fds.file), len(data)))


if __name__ == "__main__":
    main()
