"""HighwayHash64 in pure Python, for rewriting Riegeli chunks.

The reference implementation is `highwayhash.c` from the highwayhash-cffi
package (Google's Apache-2.0 HighwayHash, portable path). This is a direct
translation of it, not a reconstruction: the `highwayhash` PyPI package has no
wheel for Python 3.13, which is what Colab runs, and without a hasher the
patcher produces containers libtpu refuses to read.

Correctness is checked, not assumed. `SELFTEST` holds vectors produced by the
reference C implementation, `verify()` compares against them, and
`pf_riegeli._hh()` refuses to use this module if it fails.

    python3 pf_highway.py --selftest
    python3 pf_highway.py FILE...        # verify a real Riegeli container

MIT, same license as the rest of anubis-solver.
"""

import struct
import sys

MASK = (1 << 64) - 1

MUL0 = (0xDBE6D5D5FE4CCE2F, 0xA4093822299F31D0, 0x13198A2E03707344, 0x243F6A8885A308D3)
MUL1 = (0x3BD39E10CB0EF593, 0xC0ACF169B5F18A8C, 0xBE5466CF34E90C6C, 0x452821E638D01377)

RIEGELI_KEY = (0x2F696C6567656952, 0x0A7364726F636572,
               0x2F696C6567656952, 0x0A7364726F636572)

# Produced by the reference C implementation (highwayhash-cffi 0.1.6) with the
# Riegeli key above. Used to refuse a wrong port instead of writing garbage.
SELFTEST = [
    (b"", "e19f13c0e9b1c372"),
    (b"abc", "d90e8dc146e92f67"),
    (bytes(32), "94cb9ce80fd068fb"),
    (bytes(range(32)), "e4dcf950f56d3fb7"),
]


def _zipper_merge_and_add(v1, v0):
    """Returns (add1, add0), the two values `ZipperMergeAndAdd` accumulates."""
    add0 = ((((v0 & 0xFF000000) | (v1 & 0xFF00000000)) >> 24) |
            (((v0 & 0xFF0000000000) | (v1 & 0xFF000000000000)) >> 16) |
            (v0 & 0xFF0000) | ((v0 & 0xFF00) << 32) |
            ((v1 & 0xFF00000000000000) >> 8) | ((v0 << 56) & MASK)) & MASK
    add1 = ((((v1 & 0xFF000000) | (v0 & 0xFF00000000)) >> 24) |
            (v1 & 0xFF0000) | ((v1 & 0xFF0000000000) >> 16) |
            ((v1 & 0xFF00) << 24) | ((v0 & 0xFF000000000000) >> 8) |
            ((v1 & 0xFF) << 48) | (v0 & 0xFF00000000000000)) & MASK
    return add1, add0


def _rotate32_by(lanes, count):
    """Rotate the two 32-bit halves of every lane, as the reference does."""
    norm = (32 - count) & 31
    out = []
    for lane in lanes:
        lo = ((lane & 0xFFFFFFFF) << count | (lane & 0xFFFFFFFF) >> norm) & 0xFFFFFFFF
        hi = (((lane >> 32) << count | (lane >> 32) >> norm) & 0xFFFFFFFF)
        out.append(lo | (hi << 32))
    return out


class HighwayHash64:
    def __init__(self, key):
        self.mul0 = list(MUL0)
        self.mul1 = list(MUL1)
        self.v0 = [MUL0[i] ^ key[i] for i in range(4)]
        self.v1 = [MUL1[i] ^ (((key[i] >> 32) | (key[i] << 32)) & MASK) for i in range(4)]

    def update(self, lanes):
        for i in range(4):
            self.v1[i] = (self.v1[i] + self.mul0[i] + lanes[i]) & MASK
            self.mul0[i] ^= ((self.v1[i] & 0xFFFFFFFF) * (self.v0[i] >> 32)) & MASK
            self.v0[i] = (self.v0[i] + self.mul1[i]) & MASK
            self.mul1[i] ^= ((self.v0[i] & 0xFFFFFFFF) * (self.v1[i] >> 32)) & MASK

        a1, a0 = _zipper_merge_and_add(self.v1[1], self.v1[0])
        self.v0[1] = (self.v0[1] + a1) & MASK
        self.v0[0] = (self.v0[0] + a0) & MASK
        a1, a0 = _zipper_merge_and_add(self.v1[3], self.v1[2])
        self.v0[3] = (self.v0[3] + a1) & MASK
        self.v0[2] = (self.v0[2] + a0) & MASK
        a1, a0 = _zipper_merge_and_add(self.v0[1], self.v0[0])
        self.v1[1] = (self.v1[1] + a1) & MASK
        self.v1[0] = (self.v1[0] + a0) & MASK
        a1, a0 = _zipper_merge_and_add(self.v0[3], self.v0[2])
        self.v1[3] = (self.v1[3] + a1) & MASK
        self.v1[2] = (self.v1[2] + a0) & MASK

    def update_packet(self, packet):
        self.update(struct.unpack("<QQQQ", bytes(packet)))

    def update_remainder(self, tail):
        size_mod32 = len(tail)
        size_mod4 = size_mod32 & 3
        # The reference computes `remainder = bytes + (size_mod32 & ~3)` and then
        # indexes *around* it, including before it. Keep absolute indices into
        # `tail` so those reads land where C puts them.
        base = size_mod32 & ~3
        packet = bytearray(32)
        for i in range(4):
            self.v0[i] = (self.v0[i] + (size_mod32 << 32) + size_mod32) & MASK
        self.v1 = _rotate32_by(self.v1, size_mod32)
        for i in range(base):
            packet[i] = tail[i]
        if size_mod32 & 16:
            for i in range(4):
                packet[28 + i] = tail[base + i + size_mod4 - 4]
        elif size_mod4:
            packet[16] = tail[base]
            packet[17] = tail[base + (size_mod4 >> 1)]
            packet[18] = tail[base + size_mod4 - 1]
        self.update_packet(packet)

    def permute_and_update(self):
        v = self.v0
        self.update([((v[2] >> 32) | (v[2] << 32)) & MASK,
                     ((v[3] >> 32) | (v[3] << 32)) & MASK,
                     ((v[0] >> 32) | (v[0] << 32)) & MASK,
                     ((v[1] >> 32) | (v[1] << 32)) & MASK])

    def finalize64(self):
        for _ in range(4):
            self.permute_and_update()
        return (self.v0[0] + self.v1[0] + self.mul0[0] + self.mul1[0]) & MASK


def highwayhash_64(key, data):
    """HighwayHash64 of `data` under `key` (four u64 words)."""
    state = HighwayHash64(key)
    data = bytes(data)
    off = 0
    while off + 32 <= len(data):
        state.update(struct.unpack_from("<QQQQ", data, off))
        off += 32
    if len(data) - off:
        state.update_remainder(data[off:])
    return state.finalize64()


def riegeli_hash(data):
    return highwayhash_64(RIEGELI_KEY, data)


def verify():
    """True when this port reproduces the reference vectors."""
    for data, expect in SELFTEST:
        if riegeli_hash(data).to_bytes(8, "little").hex() != expect:
            return False
    return True


def _main(argv):
    sys.path.insert(0, __file__.rsplit("/", 1)[0])

    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    if argv[0] == "--selftest":
        ok = verify()
        for data, expect in SELFTEST:
            got = riegeli_hash(data).to_bytes(8, "little").hex()
            print(f"  len {len(data):2d}: {got} {'ok' if got == expect else 'MISMATCH'}")
        print("selftest:", "ok" if ok else "FAILED")
        return 0 if ok else 1

    import pf_riegeli
    rc = 0
    for path in argv:
        chunks = pf_riegeli.chunks(path)[1]
        good = sum(1 for c in chunks if c["header_ok"] and c["data_ok"])
        print(f"{path}: {len(chunks)} chunks, {good} verified")
        if good != len(chunks) or not chunks:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
