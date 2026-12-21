#!/usr/bin/env python3
"""In-place editor for a Riegeli/records TPU executable (libtpu 0.0.50/0.0.54).

The container is understood by `pf_riegeli`: 64 KiB blocks with 24-byte block
headers, chunks with a 40-byte header, HighwayHash-64 over both `header[8:40]`
and the chunk data. Editing a byte means rewriting it in place *and*
recomputing both hashes, otherwise libtpu refuses the load with
"chunk data hash mismatch".

    python3 pf_patch.py TMPL --list
    python3 pf_patch.py TMPL --zero-body /tmp/zeroed.bin
    python3 pf_patch.py TMPL --set-body-byte 0 0x00 /tmp/patched.bin
"""
import argparse
import struct
import sys

from pf_riegeli import BLOCK, BLOCK_HEADER, CHUNK_HEADER, _hh, records_from_chunk


def map_range(start, rel, length):
    """Physical file spans for a logical chunk range.

    A chunk is laid out with 24-byte block headers before every 64 KiB block.
    `start` is the physical offset of the chunk (its 40-byte header).
    """
    spans = []
    p = start
    skip = rel
    while skip:
        if p % BLOCK == 0:
            p += BLOCK_HEADER
        take = min(skip, BLOCK - (p % BLOCK))
        p += take
        skip -= take
    left = length
    while left:
        if p % BLOCK == 0:
            p += BLOCK_HEADER
        take = min(left, BLOCK - (p % BLOCK))
        spans.append((p, take))
        p += take
        left -= take
    return spans


class File:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, "rb").read())
        self.chunks = self._parse()

    def _parse(self):
        from pf_riegeli import Reader
        r = Reader(bytes(self.data))
        out = []
        while r.p < len(self.data):
            start = r.p
            hdr = r.read(CHUNK_HEADER)
            if len(hdr) < CHUNK_HEADER:
                break
            data_size = struct.unpack_from("<Q", hdr, 8)[0]
            body = r.read(data_size)
            out.append(dict(start=start, header=hdr, data=body))
            r.align(start, int.from_bytes(hdr[25:32], "little"))
        return out

    def write_logical(self, chunk, rel, blob):
        for (phys, take), src in zip(map_range(chunk["start"], rel, len(blob)),
                                     self._split(blob, chunk["start"], rel)):
            self.data[phys:phys + take] = src

    def _split(self, blob, start, rel):
        out, off = [], 0
        for phys, take in map_range(start, rel, len(blob)):
            out.append(blob[off:off + take])
            off += take
        return out

    def read_logical(self, chunk, rel, length):
        out = bytearray()
        for phys, take in map_range(chunk["start"], rel, length):
            out += self.data[phys:phys + take]
        return bytes(out)

    def body_chunk(self):
        """(chunk index, body offset, body length) for the executable body."""
        for i, c in enumerate(self.chunks):
            if int.from_bytes(c["header"][25:32], "little") != 1:
                continue
            rec = records_from_chunk(dict(type=c["header"][24], data=c["data"],
                                          num_records=1))[0]
            try:
                return (i,) + find_body(rec)
            except Exception:
                continue
        raise SystemExit("no executable body found")

    def records(self):
        for i, c in enumerate(self.chunks):
            yield i, records_from_chunk(dict(type=c["header"][24],
                                            data=c["data"],
                                            num_records=int.from_bytes(c["header"][25:32], "little")))

    def set_record(self, index, blob, rehash=True):
        c = self.chunks[index]
        nrec = int.from_bytes(c["header"][25:32], "little")
        if nrec != 1:
            raise SystemExit("chunk %d has %d records; only single-record chunks are supported"
                             % (index, nrec))
        old = records_from_chunk(dict(type=c["header"][24], data=c["data"], num_records=1))[0]
        if len(blob) != len(old):
            raise SystemExit("record %d must stay %d bytes, got %d"
                             % (index, len(old), len(blob)))
        # chunk data = [comp][sizes varint][sizes][values]
        comp = c["data"][0]
        p = 1
        sizes_size = 0
        shift = 0
        while True:
            b = c["data"][p]
            p += 1
            sizes_size |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        p += sizes_size
        vals_off = p
        self.write_logical(c, CHUNK_HEADER + vals_off, bytes(blob))
        # recompute data hash over the whole chunk data
        data = self.read_logical(c, CHUNK_HEADER, len(c["data"]))
        hh = _hh() if rehash else None
        if hh is None:
            # No HighwayHash available (the pip package has no wheel for 3.13).
            # Leave the stored hashes as they were; whether the reader verifies
            # them is then an experiment rather than an assumption.
            c["data"] = data
            return
        new_data_hash = hh(data)
        hdr = bytearray(c["header"])
        hdr[16:24] = new_data_hash
        new_hdr_hash = hh(bytes(hdr[8:40]))
        hdr[0:8] = new_hdr_hash
        self.write_logical(c, 0, bytes(hdr))
        c["header"] = bytes(hdr)
        c["data"] = data

    def save(self, out):
        open(out, "wb").write(bytes(self.data))


def _fields(b):
    def varint(x, i):
        v = sh = 0
        while True:
            c = x[i]
            i += 1
            v |= (c & 0x7F) << sh
            sh += 7
            if not c & 0x80:
                return v, i

    i, out = 0, {}
    while i < len(b):
        k, i = varint(b, i)
        f, wt = k >> 3, k & 7
        if wt == 0:
            v, i = varint(b, i)
            out[f] = v
        elif wt == 2:
            n, i = varint(b, i)
            out[f] = (i, n)
            i += n
        elif wt == 5:
            out[f] = b[i:i + 4]
            i += 4
        elif wt == 1:
            out[f] = b[i:i + 8]
            i += 8
        else:
            raise ValueError((f, wt))
    return out


def _sub(b, f):
    off, n = _fields(b)[f]
    return b[off:off + n]


def find_body(record):
    """(offset, length) of initialized_data inside DeepseaExecutableProto.

    record -> 1 -> 1 (core program) -> 8 (memory segments) -> 3 (data).
    Offsets are tracked absolutely; a field's payload is never re-searched.
    """
    def sub(b, base, f):
        off, n = _fields(b)[f]
        return base + off, n

    o, n = sub(record, 0, 1)
    o, n = sub(record[o:o + n], o, 1)
    o8, n8 = sub(record[o:o + n], o, 8)
    seg = record[o8:o8 + n8]
    o3, n3 = _fields(seg)[3]
    return o8 + o3, n3


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tmpl")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--zero-body", metavar="OUT")
    ap.add_argument("--set-body-byte", nargs=2, metavar=("OFF", "HEX"),
                    help="patch one byte of the body")
    ap.add_argument("--out", metavar="OUT")
    args = ap.parse_args(argv)

    f = File(args.tmpl)
    if args.list:
        for i, c in enumerate(f.chunks):
            print("chunk %d start=%d hdr=%s data=%d"
                  % (i, c["start"], c["header"].hex()[:24], len(c["data"])))
        ci, off, n = f.body_chunk()
        print("body in chunk %d at +%d, %d bytes" % (ci, off, n))
        return 0

    ci, off, n = f.body_chunk()
    rec = records_from_chunk(dict(type=f.chunks[ci]["header"][24],
                                  data=f.chunks[ci]["data"], num_records=1))[0]
    body = bytearray(rec[off:off + n])
    if args.zero_body:
        body[:] = b"\x00" * len(body)
        out = args.zero_body
    elif args.set_body_byte:
        i = int(args.set_body_byte[0])
        body[i] = int(args.set_body_byte[1], 0)
        out = args.out
    else:
        ap.error("nothing to do")
    rec = rec[:off] + bytes(body) + rec[off + n:]
    f.set_record(ci, rec)
    f.save(out)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
