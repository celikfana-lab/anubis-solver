#!/usr/bin/env python3
"""The one ordered sweep's accumulation rule, on a machine with no GPU.

anubis_ptx_sweep() scans the nonce range once and folds every hit into a
33-entry table with anubis_ptx_levels_add().  That fold is the whole answer:
if it is right, the sweep is right.  It takes (nonce, digest) and needs no
device, so this test drives it with digests whose leading zero bits come from
hashlib.
"""

import ctypes
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import anubis_solver as A

NO_NONCE = 0x100000000


def words(digest: bytes):
    return (ctypes.c_uint32 * 8)(*[int.from_bytes(digest[i:i + 4], "big")
                                   for i in range(0, 32, 4)])


def lz(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        n += 8 - byte.bit_length()
        break
    return n


def digest_with(bits: int) -> bytes:
    """A 32-byte digest with exactly `bits` leading zero bits."""
    full, rem = divmod(bits, 8)
    out = bytearray(b"\x00" * full)
    out.append(0x80 >> rem if rem else 0xAA)   # the first 1 bit, then filler
    out.extend(b"\xAA" * (32 - len(out)))
    assert lz(bytes(out)) == bits, (bits, lz(bytes(out)))
    return bytes(out)


def main() -> int:
    nat = A._Native()
    lib = nat.lib
    lib.anubis_ptx_sweep.restype = ctypes.c_int
    lib.anubis_ptx_sweep.argtypes = [
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_int,
        ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_double),
    ]
    lib.anubis_ptx_levels_add.restype = None
    lib.anubis_ptx_levels_add.argtypes = [
        ctypes.POINTER(ctypes.c_uint64), ctypes.c_int, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]

    levels = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
    ok = True

    def add(nonce, digest, min_bits=18):
        lib.anubis_ptx_levels_add(levels, min_bits, nonce, words(digest))

    # 1. one hit at k zeros answers exactly levels min_bits..k
    d = digest_with(25)
    k = lz(d)
    add(424242, d)
    for level in range(0, 33):
        want = 424242 if 18 <= level <= k else NO_NONCE
        got = levels[level]
        if got != want:
            print(f"FAIL case 1 level {level}: {got} != {want}")
            ok = False
    print(f"  one hit, k={k}: levels 18..{k} = 424242, rest untouched")

    # 2. a later nonce never displaces an earlier one, at any level it reaches
    levels = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
    d1, d2 = digest_with(20), digest_with(28)
    add(9_000_000, d2)
    add(5_000_000, d1)
    add(7_000_000, d2)          # loses to 5e6 at <=20, beats 9e6 above it
    # 9e6 was the first hit above 20, but 7e6 also reaches 28 and is smaller
    if levels[20] != 5_000_000 or levels[21] != 7_000_000 or levels[28] != 7_000_000:
        print(f"FAIL case 2: got d20={levels[20]} d21={levels[21]} d28={levels[28]}")
        ok = False
    print(f"  ordering: d20={levels[20]} d21={levels[21]} d28={levels[28]}")

    # 3. min_bits is honoured: a digest with fewer zeros than the floor is no-op
    levels = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
    add(1, digest_with(10), min_bits=18)
    if any(v != NO_NONCE for v in levels):
        print("FAIL case 3: a 10-bit digest wrote into an 18-bit floor table")
        ok = False
    print("  floor: a 10-bit hit writes nothing when min_bits=18")

    # 4. nonce 0xFFFFFFFF is a legal answer, distinct from the sentinel
    levels = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
    add(0xFFFFFFFF, digest_with(32))
    if levels[32] != 0xFFFFFFFF:
        print(f"FAIL case 4: d32={levels[32]}")
        ok = False
    print("  nonce 0xffffffff survives as a real answer")

    # 5. no device: the sweep reports -1 and does not claim completeness
    mid = (ctypes.c_uint32 * 8)(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                                0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
    lv = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
    done = ctypes.c_int(1)
    ms = ctypes.c_double(0.0)
    rc = lib.anubis_ptx_sweep(mid, 64, 1, 22, 32, 1 << 20, lv,
                              ctypes.byref(done), ctypes.byref(ms))
    if A._Native().lib.anubis_ptx_available() == 0:
        if rc != -1 or done.value != 0:
            print(f"FAIL case 5: no device but rc={rc} complete={done.value}")
            ok = False
        print("  no device: rc=-1, complete=0")
    else:
        print(f"  device present: rc={rc} complete={done.value} (not asserted)")

    print("sweep levels:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
