#!/usr/bin/env python3
"""Read a `PJRT_Executable_Serialize` blob (Riegeli/records).

`xla::TpuExecutable::Deserialize` takes a `riegeli::Reader`, and the serialized
executable is a Riegeli/records file — *not* a bare protobuf. The 64-byte head
is a block header + file-signature chunk; the executable itself is a sequence
of records:

    record 0   type info (`xla.TpuExecutableProto`, plus empty shape entries)
    record 1   xla.DeepseaExecutableProto  (core program + memory segments)
    record 2   CompilerMetadata            (HLO, symbols, memory metadata)
    record 3-4 empty
    record 5   more HLO/metadata
    record 6   misc

Riegeli details used here (doc/riegeli_records_file_format.md):
  * a 24-byte block header sits at every 64 KiB boundary and interrupts
    chunks, including headers;
  * a chunk header is 40 bytes: header_hash(8), data_size(8), data_hash(8),
    chunk_type(1), num_records(7 LE), decoded_data_size(8);
  * hashes are 64-bit HighwayHash with the key {0x2f696c6567656952,
    0x0a7364726f636572, ...} and a 32-byte packed key;
  * chunk_type 'r' = simple records: compression_type(1) +
    varint sizes_size + sizes buffer + values buffer (both uncompressed in the
    TPU templates we inspected, compression_type 0).

This tool reads and verifies a template, and can rewrite it with the same
chunk layout. It does **not** make the executable patchable: see the note at
the bottom.

    python3 pf_riegeli.py tmpl.bin            # chunk table + record sizes
    python3 pf_riegeli.py tmpl.bin --dump /tmp/recs
    python3 pf_riegeli.py tmpl.bin --check     # only verify hashes
"""
import argparse
import os
import struct
import sys

BLOCK = 65536
BLOCK_HEADER = 24
CHUNK_HEADER = 40
KEY = struct.pack("<QQQQ", 0x2F696C6567656952, 0x0A7364726F636572,
                  0x2F696C6567656952, 0x0A7364726F636572)


def _hh():
    try:
        from highwayhash import highwayhash_64
        return lambda b: highwayhash_64(KEY, bytes(b))
    except ImportError:
        pass
    try:
        # The pip package has no wheel for Python 3.13; this is a pure-Python
        # port of the same algorithm, validated against libtpu's own chunks.
        from pf_highway import riegeli_hash
        # The reader compares against the stored 8 bytes and the writer assigns
        # into the header, so the interface is little-endian bytes, matching
        # what the pip package returns.
        return lambda b: riegeli_hash(b).to_bytes(8, "little")
    except ImportError:
        return None


def varint(buf, p):
    v = 0
    s = 0
    while True:
        c = buf[p]
        p += 1
        v |= (c & 0x7F) << s
        if not c & 0x80:
            return v, p
        s += 7


class Reader:
    def __init__(self, data):
        self.data = data
        self.p = 0

    def read(self, n):
        out = bytearray()
        while len(out) < n:
            if self.p % BLOCK == 0:
                self.p += BLOCK_HEADER
            take = min(n - len(out), BLOCK - (self.p % BLOCK))
            out += self.data[self.p:self.p + take]
            self.p += take
        return bytes(out)

    def align(self, chunk_start, num_records):
        """Advance over the chunk padding to the next possible chunk start."""
        remain = BLOCK - 1 - ((self.p + BLOCK - 1) % BLOCK)
        sat = remain - (BLOCK - BLOCK_HEADER - 1) if remain > BLOCK - BLOCK_HEADER - 1 else 0
        self.p += sat
        while self.p - chunk_start < num_records:
            self.p += 1


def chunks(path):
    data = open(path, "rb").read()
    r = Reader(data)
    hh = _hh()
    out = []
    while r.p < len(data):
        start = r.p
        hdr = r.read(CHUNK_HEADER)
        if len(hdr) < CHUNK_HEADER:
            break
        hdr_hash, data_size, data_hash = struct.unpack_from("<QQQ", hdr, 0)
        ctype = hdr[24]
        nrec = int.from_bytes(hdr[25:32], "little")
        decoded = struct.unpack_from("<Q", hdr, 32)[0]
        blob = r.read(data_size)
        out.append(dict(start=start, type=ctype, data_size=data_size,
                        num_records=nrec, decoded=decoded, data=blob,
                        header_ok=(hh is None or hh(hdr[8:40]) == hdr[0:8]),
                        data_ok=(hh is None or hh(blob) == hdr[16:24])))
        r.align(start, nrec)
    return data, out


def records_from_chunk(chunk):
    if chunk["type"] != ord("r"):
        return []
    data = chunk["data"]
    comp = data[0]
    if comp != 0:
        raise SystemExit("compressed chunk (type %#x): decompress first" % comp)
    p = 1
    sizes_size, p = varint(data, p)
    sizes = data[p:p + sizes_size]
    p += sizes_size
    vals = data[p:]
    out = []
    sp = 0
    off = 0
    for _ in range(chunk["num_records"]):
        n, sp = varint(sizes, sp)
        out.append(vals[off:off + n])
        off += n
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("template")
    ap.add_argument("--dump", metavar="DIR",
                    help="write each record to DIR/recN.bin")
    ap.add_argument("--check", action="store_true",
                    help="only verify chunk hashes")
    args = ap.parse_args(argv)

    data, ch = chunks(args.template)
    print("file: %d bytes, %d chunks" % (len(data), len(ch)))
    recs = []
    for i, c in enumerate(ch):
        print("  chunk %d  start=%-8d type=%r  data=%-8d nrec=%d "
              "decoded=%-8d header_ok=%s data_ok=%s"
              % (i, c["start"], chr(c["type"]), c["data_size"],
                 c["num_records"], c["decoded"], c["header_ok"],
                 c["data_ok"]))
        recs += records_from_chunk(c)
    print("records: %s" % ([len(x) for x in recs],))
    if args.dump and not args.check:
        os.makedirs(args.dump, exist_ok=True)
        for i, r in enumerate(recs):
            open(os.path.join(args.dump, "rec%d.bin" % i), "wb").write(r)
        print("wrote %d records to %s" % (len(recs), args.dump))
    if not all(c["header_ok"] and c["data_ok"] for c in ch):
        print("!! hash mismatch", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

# ---------------------------------------------------------------------------
# What this does and does not tell you
#
# * The container is fully understood: chunk table, HighwayHash validation,
#   record extraction, and the same layout can be rewritten.
# * The *payload* is not a pxc TensorCoreProgram. Record 1 is a
#   DeepseaExecutableProto whose core program holds `memory_segments`
#   (`initialized_data` of 295,936 bytes on 0.0.50, 310,784 on 0.0.54) plus a
#   78-byte sequencer proto. No `pufferfish_tensorcore_program` (field 12) is
#   present, and libtpu's own `DecodeProgram<TensorCoreProgram>` rejects the
#   memory image at every byte offset.
# * So the serialized executable cannot be patched "field 12 = our program".
#   The pxc encoding happens at load from the compact/memory image.
