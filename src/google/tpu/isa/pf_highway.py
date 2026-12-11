"""HighwayHash64 in pure Python, for rewriting Riegeli chunks.

The `highwayhash` PyPI package has no wheel for Python 3.13, which is what
Colab runs, so the patcher could not recompute a chunk hash and libtpu rejected
every modified executable. This module removes that dependency.

The algorithm is a direct port of `HighwayHash64State` from libtpu-rs
(`crates/libtpu-core/src/proto/descriptor.rs`), which in turn is the standard
Google HighwayHash64. Correctness is not assumed: `pf_riegeli.py FILE --check`
recomputes the hashes of a real libtpu-made file and compares them with the ones
stored in it, so this implementation is only used after it reproduces libtpu's
own hashes byte for byte.

    python3 pf_highway.py <file> [<file> ...]     # verify a Riegeli file

MIT, same license as the rest of anubis-solver.
"""

import struct
import sys

MASK = (1 << 64) - 1

MUL0 = (0xDBE6D5D5FE4CCE2F, 0xA4093822299F31D0, 0x13198A2E03707344, 0x243F6A8885A308D3)
MUL1 = (0x3BD39E10CB0EF593, 0xC0ACF169B5F18A8C, 0xBE5466CF34E90C6C, 0x452821E638D01377)

# Riegeli's key, as the four little-endian u64 words libtpu uses.
RIEGELI_KEY = struct.unpack("<QQQQ", struct.pack(
    "<QQQQ", 0x2F696C6567656952, 0x0A7364726F636572,
    0x2F696C6567656952, 0x0A7364726F636572))


def rotl(x, n):
    n &= 63
    if n == 0:
        return x & MASK
    return ((x << n) | (x >> (64 - n))) & MASK


def zipper_merge_word(v0, v1):
    """The byte-level zipper merge: interleave bytes of two lanes into two."""
    b = v0.to_bytes(8, "little")
    c = v1.to_bytes(8, "little")
    w0 = int.from_bytes(bytes((b[3], c[4], b[2], c[5], c[6], b[0], b[1], c[7])), "little")
    w1 = int.from_bytes(bytes((c[3], b[4], c[2], b[5], b[6], c[0], c[1], b[7])), "little")
    return w0, w1


class HighwayHash64:
    def __init__(self, key):
        self.v0 = [MUL0[i] ^ key[i] for i in range(4)]
        self.v1 = [MUL1[i] ^ rotl(key[i], 32) for i in range(4)]
        self.mul0 = list(MUL0)
        self.mul1 = list(MUL1)

    def update_lanes(self, packet):
        for i in range(4):
            self.v1[i] = (self.v1[i] + self.mul0[i] + packet[i]) & MASK
            self.mul0[i] ^= ((self.v1[i] & 0xFFFFFFFF) * (self.v0[i] >> 32)) & MASK
            self.v0[i] = (self.v0[i] + self.mul1[i]) & MASK
            self.mul1[i] ^= ((self.v0[i] & 0xFFFFFFFF) * (self.v1[i] >> 32)) & MASK

        z00 = zipper_merge_word(self.v1[0], self.v1[1])
        z01 = zipper_merge_word(self.v1[2], self.v1[3])
        self.v0[0] = (self.v0[0] + z00[0]) & MASK
        self.v0[1] = (self.v0[1] + z00[1]) & MASK
        self.v0[2] = (self.v0[2] + z01[0]) & MASK
        self.v0[3] = (self.v0[3] + z01[1]) & MASK

        z10 = zipper_merge_word(self.v0[0], self.v0[1])
        z11 = zipper_merge_word(self.v0[2], self.v0[3])
        self.v1[0] = (self.v1[0] + z10[0]) & MASK
        self.v1[1] = (self.v1[1] + z10[1]) & MASK
        self.v1[2] = (self.v1[2] + z11[0]) & MASK
        self.v1[3] = (self.v1[3] + z11[1]) & MASK

    def update_remainder(self, rem):
        size_mod32 = len(rem)
        for i in range(4):
            self.v0[i] = (self.v0[i] + (size_mod32 << 32) + size_mod32) & MASK
            self.v1[i] = rotl(self.v1[i], size_mod32)
        buf = bytes(rem) + bytes(32 - len(rem))
        self.update_lanes(struct.unpack("<QQQQ", buf))

    def finalize64(self):
        for _ in range(4):
            permuted = [rotl(self.v0[2], 32), rotl(self.v0[3], 32),
                        rotl(self.v0[0], 32), rotl(self.v0[1], 32)]
            self.update_lanes(permuted)
        return (self.v0[0] + self.v1[0] + self.mul0[0] + self.mul1[0]) & MASK


def highwayhash_64(key, data):
    """HighwayHash64 of `data` under `key` (four u64 words)."""
    state = HighwayHash64(key)
    data = bytes(data)
    full = len(data) - (len(data) % 32)
    for off in range(0, full, 32):
        state.update_lanes(struct.unpack_from("<QQQQ", data, off))
    if full < len(data):
        state.update_remainder(data[full:])
    return state.finalize64()


def riegeli_hash(data):
    return highwayhash_64(RIEGELI_KEY, data)


def _main(argv):
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    import pf_riegeli

    if len(argv) < 2:
        print(__doc__)
        return 2
    rc = 0
    for path in argv[1:]:
        data = open(path, "rb").read()
        bad = 0
        total = 0
        hh = riegeli_hash
        for header, payload in pf_riegeli._chunks(data):  # type: ignore[attr-defined]
            total += 1
            if hh(header[8:40]) != struct.unpack_from("<Q", header, 0)[0]:
                bad += 1
            if hh(payload) != struct.unpack_from("<Q", header, 16)[0]:
                bad += 1
        print(f"{path}: {total} chunks, {bad} hashes wrong")
        rc |= (1 if bad or total == 0 else 0)
    return rc


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
