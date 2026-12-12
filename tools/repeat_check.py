#!/usr/bin/env python3
"""repeat_check.py -- which difficulties of a challenge answer with the same nonce?

For one challenge the solver answers, for difficulty 1..32, with the first
nonce whose SHA-256 starts with that many zero bits.  Several difficulties
share one nonce, e.g. the 32-byte port KAT:

    [17]..[22] = 91880
    [24]..[27] = 26992369
    [30]..[32] = 966232523

That is not a bug: when the winning hash for difficulty d happens to have more
than d zero bits, the same nonce is also the first hit for d+1, d+2, ... until
the extra zeros run out.  Half the time the hash has one zero bit more than
needed, a quarter two more, and so on, so runs of equal nonces are expected
about 50% / 25% / 12.5% ...

This tool does exactly what you would do by hand:

    for each random Anubis challenge:
        solve difficulty 1..32, keep (nonce, response) for every difficulty
        append the whole row to a JSONL file
        print which difficulties repeat, like [17-22] nonce=91880

and, after the run (or on any earlier file), `--report FILE` re-reads the
JSONL and shows the repeats again, no hashing needed.

    python3 tools/repeat_check.py --selftest         # SHA-256 layout vs hashlib
    python3 tools/repeat_check.py --verify-table     # the shipped 32-byte KAT
    python3 tools/repeat_check.py --challenges 100 --jsonl rows.jsonl
    python3 tools/repeat_check.py --challenges 100000 --jsonl rows.jsonl --resume
    python3 tools/repeat_check.py --report rows.jsonl

GPU: the library's PTX SHA-256 kernel, through anubis_ptx_solve() (SPEED.md:
~2.5 GH/s wall on one Colab T4, ~2x on two).  The PTX is embedded in
libanubis_solver.so, so no CUDA toolkit is needed at run time.  Without a
device the same scan runs on the CPU backend.  Every result is re-hashed with
hashlib before it counts; a PTX answer that fails the check is replaced by the
CPU answer instead of being written.

Challenges are 64 random bytes (128 hex chars), which is what Anubis puts in
randomData and exactly the prefix shape the PTX kernel hashes
(`prefix || u32 nonce`, prefix a whole number of SHA-256 blocks).  The
32-byte vector the console ports use is a one-block message the PTX kernel
cannot express, so --verify-table checks that one on the CPU.

A difficulty can also have no answer at all: the nonce is a u32, so difficulty
32 asks for a hit in a 2**32-nonce space that expects one 32-bit hit, and about
37% of challenges have none.  Those rows are written as null and left out of
the statistics; --report prints them as missing.

Cost: on the GPU the whole table comes from one ordered pass
(anubis_ptx_sweep(), levels 22..32) rather than one search per difficulty.  A
per-difficulty search costs the sum of the first-hit lengths, about 2**33
hashes, and a second capped scan each to prove minimality, so about 2**34:
~7 s on one T4 at the 2.4 GH/s SPEED.md measures for a sustained scan.  The
sweep costs the largest search once -- it stops at the first difficulty-32
nonce, or after the whole nonce space when there is none -- so about 0.63 *
2**32 hashes, ~1.5 s on one T4 and under a second on two.  --no-sweep restores
the old shape for comparison; they must produce the same table.

Levels below 22 stay on the per-difficulty path: at 2**-18 a 2**22-nonce
launch produces ~16 hits and the kernel has eight result slots, so the sweep
would have to detect the loss and rescan.  Those four levels are 0.1% of the
work, so this costs nothing.

Scans are broken into launches of ANUBIS_PTX_CHUNK nonces (the loader's
default 2**22): --chunk 16777216 is the value SPEED.md's sustained number was
measured with, and needs a quarter as many sync round trips.

So 10 challenges are well under a minute on one T4, 1000 about 20 minutes,
100000 about a day -- use --jsonl plus --resume and spread that over sessions.

The sweep and the per-difficulty path must agree: run the same seed with and
without --no-sweep and diff the JSONL -- every nonce should be identical and
only the clock should move.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

BITS_MAX = 32
GPU_MIN_DIFFICULTY = 18     # below this a CPU scan is cheaper than a GPU launch
CHALLENGE_BYTES = 64        # Anubis randomData is 64 bytes / 128 hex chars
CHUNK = 0                   # --chunk: nonces per launch, 0 = the loader default
NO_NONCE = 0x100000000      # anubis_ptx_sweep()'s "level not reached"
SWEEP_MIN_BITS = 22         # below this one chunk holds more hits than 8 slots
SWEEP = True                # --no-sweep: one per-difficulty search instead

# The 32-byte vector the DOS/PS1/PS2 ports ship (last byte 0xef -> LE nonce).
# Verbatim from src/ms-dos/main.c and src/sony/ps2/main.c.
TEST_VECTOR_HEX = (
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
TEST_ANSWERS = {
    1: (1, "45468928bc0d62a4ad4edf1e001b792f263359455a18d8ccdea88ed390bb759f"),
    2: (3, "1f880b1657ce907deae6da65f87adb412d191ef0c204433f93383d55b484d6af"),
    3: (3, "1f880b1657ce907deae6da65f87adb412d191ef0c204433f93383d55b484d6af"),
    4: (8, "0c824ebe7ee33821d14f18ccc20ec90c84877f86f5b4254b74ff733665e180b8"),
    5: (40, "06d0999f12f22a98f2beab39a2bb5439b15939829211ee3b9a7064b9480d754f"),
    6: (122, "0199f20f74552aed89bde8e6eb4c2df0d23ab89f8c9c2cdfcce1ab6688cfccf4"),
    7: (122, "0199f20f74552aed89bde8e6eb4c2df0d23ab89f8c9c2cdfcce1ab6688cfccf4"),
    8: (802, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c"),
    9: (802, "0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c"),
    10: (877, "0039a58027fe3ac22c61695aca5b55d9b4d21d8221bdc5a03140e82d5a13006e"),
    11: (972, "001ae9378e53277b0ad06596f58765ee2d223818bfea075f45bf84aa215de189"),
    12: (1206, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee"),
    13: (1206, "00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee"),
    14: (33547, "0001c3a17a85fd96d2dbd2002a22e99309a2a44d97b9aaaa76ef45cfe2e641b8"),
    15: (33547, "0001c3a17a85fd96d2dbd2002a22e99309a2a44d97b9aaaa76ef45cfe2e641b8"),
    16: (88446, "000081e2b0b9706220737407c47baa30470ac4f670ae1b8a9c5a464e4e01bb68"),
    17: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    18: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    19: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    20: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    21: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    22: (91880, "0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738"),
    23: (21259689, "0000016094edcbc4bc8bbd2a0e4fa8daef4844afce12a434a4bda45d515026b0"),
    24: (26992369, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0"),
    25: (26992369, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0"),
    26: (26992369, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0"),
    27: (26992369, "0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0"),
    28: (103494139, "000000059bc92597c96568cf4b2119e413cb36bb69c2921addfd84bc780a2835"),
    29: (103494139, "000000059bc92597c96568cf4b2119e413cb36bb69c2921addfd84bc780a2835"),
    30: (966232523, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2"),
    31: (966232523, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2"),
    32: (966232523, "0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2"),
}


# ---------------------------------------------------------------------------
# hashing helpers
# ---------------------------------------------------------------------------


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for byte in digest:
        if byte == 0:
            n += 8
            continue
        n += 8 - byte.bit_length()
        break
    return n


def nonce_bytes(nonce: int, use_le: bool) -> bytes:
    return int(nonce).to_bytes(4, "little" if use_le else "big")


def digest_for(challenge: bytes, nonce: int, use_le: bool) -> bytes:
    return hashlib.sha256(challenge + nonce_bytes(nonce, use_le)).digest()


def use_le_for(challenge: bytes) -> bool:
    """Anubis' rule, as anubis_solve_bits() applies it."""
    return bool(challenge) and challenge[-1] >= 0x80


# ---------------------------------------------------------------------------
# SHA-256 compression, only for --selftest: proves the PTX kernel's block
# layout (midstate(prefix64) || nonce || pad) against hashlib.
# ---------------------------------------------------------------------------

_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def compress(state, block: bytes):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        t1 = (h + s1 + ch + _K[i] + w[i]) & 0xFFFFFFFF
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & 0xFFFFFFFF
        h, g, f, e = g, f, e, (d + t1) & 0xFFFFFFFF
        d, c, b, a = c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h))]


# ---------------------------------------------------------------------------
# The library: anubis_solve_bits() and anubis_ptx_solve()
# ---------------------------------------------------------------------------


class Backend:
    """CPU search plus the PTX kernel, both with every answer re-verified."""

    def __init__(self, engine: str = "auto"):
        import anubis_solver as A  # imported here so --report needs no .so

        self.native = A._Native()
        self.lib = self.native.lib
        self.lib.anubis_sha256_midstate.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint32)
        ]
        self.lib.anubis_sha256_midstate.restype = ctypes.c_int
        self.lib.anubis_ptx_available.restype = ctypes.c_int
        self.lib.anubis_ptx_solve.argtypes = [
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
            ctypes.c_double, ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_char), ctypes.POINTER(ctypes.c_double),
        ]
        self.lib.anubis_ptx_solve.restype = ctypes.c_int
        self.sweep_fn = getattr(self.lib, "anubis_ptx_sweep", None)
        if self.sweep_fn is not None:
            self.sweep_fn.argtypes = [
                ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_int,
                ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_double),
            ]
            self.sweep_fn.restype = ctypes.c_int

        # cpu_first_nonce() asks solve_bits() for the first nonce, and
        # solve_bits() hands the work to the PTX kernel once the expected
        # search passes ANUBIS_PTX_MIN_WORK (default 2**16, i.e. difficulty
        # 16) -- on a GPU box, on threads=1, silently.  That kernel reports
        # the smallest of up to eight hits in the first chunk that had any,
        # which is not the first nonce.  Pin sha256 to the CPU: the direct
        # anubis_ptx_solve() calls below bypass this preference anyway.
        fn = getattr(self.lib, "anubis_set_preferred_backend", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            fn.restype = ctypes.c_int
            fn(b"sha256", b"cpu")

        available = bool(self.lib.anubis_ptx_available())
        if engine == "gpu" and not available:
            raise SystemExit("--engine gpu requested but anubis_ptx_available() is 0")
        self.gpu = available and engine in ("auto", "gpu")
        self.fallback_warned = False
        self.ptx_info = ""
        if available:
            self.lib.anubis_ptx_info.restype = ctypes.c_char_p
            self.ptx_info = (self.lib.anubis_ptx_info() or b"").decode("utf-8", "replace")

    # -- GPU ------------------------------------------------------------
    def ptx_any_nonce(self, mid, prefix_len: int, use_le: bool, difficulty: int,
                      max_nonce: int = 0xFFFFFFFF, budget_ms: float = 0.0):
        """Return (rc, nonce, ms). rc 0 hit, 1 exhausted, -1 backend failure.

        ANUBIS_PTX_CHUNK sizes one launch: the loader reads it per call, so
        --chunk takes effect here and nowhere else.  0 leaves the loader's
        2**22 default, which is 4x more sync round trips than the sustained
        benchmark in SPEED.md uses (it sets 2**24).
        """
        if CHUNK:
            os.environ["ANUBIS_PTX_CHUNK"] = str(CHUNK)
        else:
            os.environ.pop("ANUBIS_PTX_CHUNK", None)
        nonce = ctypes.c_uint32(0)
        out = ctypes.create_string_buffer(65)
        ms = ctypes.c_double(0.0)
        rc = self.lib.anubis_ptx_solve(
            mid, prefix_len, 1, 1 if use_le else 0, difficulty, 1,
            max_nonce, budget_ms, ctypes.byref(nonce),
            ctypes.cast(out, ctypes.POINTER(ctypes.c_char)), ctypes.byref(ms),
        )
        return rc, nonce.value, ms.value

    def ptx_first_nonce(self, mid, prefix_len: int, use_le: bool, difficulty: int,
                        prove: bool = True):
        """The first nonce of `difficulty`, exactly.

        Find any hit with a generous cap, then ask "is there anything below
        this nonce?" until the answer is no.  That proof does not depend on
        how many hits a launch can store, which is the one part of the
        loader's contract that is easy to get wrong.

        rc=1 therefore always means the whole u32 nonce space was scanned and
        holds no answer: from difficulty 29 on the 8x cap is already the whole
        space, and a retry there would scan the identical range a second time
        for nothing.
        """
        full = 0xFFFFFFFF
        cap = min(full, 8 * (1 << difficulty))
        rc, nonce, ms = self.ptx_any_nonce(mid, prefix_len, use_le, difficulty, cap)
        if rc != 0 and cap < full:
            # the cap ran out, not the nonce space: ask again without one
            rc, nonce, ms = self.ptx_any_nonce(mid, prefix_len, use_le, difficulty, full)
        if rc != 0:
            return rc, None, ms
        while prove and nonce > 0:
            rc, smaller, ms2 = self.ptx_any_nonce(
                mid, prefix_len, use_le, difficulty, nonce - 1)
            ms += ms2
            if rc != 0:
                break
            nonce = smaller
        return 0, nonce, ms

    def midstate(self, prefix: bytes):
        mid = (ctypes.c_uint32 * 8)()
        rc = self.lib.anubis_sha256_midstate(prefix, len(prefix), mid)
        if rc != 0:
            raise RuntimeError(f"anubis_sha256_midstate failed: {rc}")
        return mid

    def provenance(self) -> dict:
        """What answered the questions, in a form a stranger can check."""
        import hashlib as _h

        lib = self.native.lib
        path = getattr(lib, "_name", None) or getattr(lib, "name", None)
        try:
            with open(path, "rb") as f:          # type: ignore[arg-type]
                digest = _h.sha256(f.read()).hexdigest()[:16]
        except (OSError, TypeError):
            digest = ""
        return {
            "engine": "ptx" if self.gpu else "cpu",
            "ptx": self.ptx_info,
            "lib": str(path) if path else "",
            "lib_sha256_16": digest,
            "backends": self.native.backends_available(),
            "sweep": self.sweep_fn is not None,
        }

    # -- one pass, all difficulties --------------------------------------
    def sweep(self, mid, prefix_len: int, use_le: bool, top_bits: int,
              max_nonce: int = 0xFFFFFFFF, min_bits: int = SWEEP_MIN_BITS):
        """One ordered pass: levels[d] = the first nonce whose digest has at
        least d leading zero bits, for min_bits <= d <= top_bits.

        Returns (levels, complete, ms).  levels is None when the backend or the
        library has no sweep; complete is 0 when a launch produced more hits
        than the kernel's eight result slots could hold, which means some level
        may have been answered by a later nonce than it should be, so the table
        cannot be trusted.
        """
        if self.sweep_fn is None:
            return None, 0, 0.0
        top_bits = min(int(top_bits), 32)
        mid_bits = max(1, min(int(min_bits), top_bits))
        lv = (ctypes.c_uint64 * 33)(*([NO_NONCE] * 33))
        complete = ctypes.c_int(0)
        ms = ctypes.c_double(0.0)
        rc = self.sweep_fn(mid, prefix_len, 1 if use_le else 0, mid_bits,
                           top_bits, max_nonce, lv, ctypes.byref(complete),
                           ctypes.byref(ms))
        if rc != 0:
            return None, 0, ms.value
        levels = {d: (None if lv[d] == NO_NONCE else lv[d])
                  for d in range(mid_bits, top_bits + 1)}
        return levels, complete.value, ms.value

    # -- CPU ------------------------------------------------------------
    def cpu_first_nonce(self, challenge_hex: str, difficulty: int):
        """threads=1: the batch lanes cover consecutive nonces in order, so
        this is the true first nonce, not just the first one found.  None when
        the whole u32 nonce space has no answer."""
        try:
            nonce, _hex, _ms = self.native.solve_bits(
                challenge_hex, difficulty, 1, 0.0)
        except Exception as exc:        # SolverError: search space exhausted
            if "unsolved" in repr(exc).lower() or "exhaust" in repr(exc).lower():
                return None
            raise
        return nonce


# ---------------------------------------------------------------------------
# One challenge -> the 32 (nonce, response) rows
# ---------------------------------------------------------------------------


def repeat_groups(table: dict, max_difficulty: int):
    """[(first_difficulty, last_difficulty, nonce), ...]  nonce None = no answer."""
    groups, d = [], 1
    while d <= max_difficulty:
        if table[d] is None:
            groups.append((d, d, None))
            d += 1
            continue
        end = d
        while end < max_difficulty and table[end + 1] == table[d]:
            end += 1
        groups.append((d, end, table[d]))
        d = end + 1
    return groups


def build_table(backend: Backend, challenge: bytes, max_difficulty: int,
                prove: bool = True, log=None, sources: dict | None = None):
    use_le = use_le_for(challenge)
    hex_challenge = challenge.hex()
    gpu_ok = backend.gpu and len(challenge) % 64 == 0
    mid = backend.midstate(challenge) if gpu_ok else None

    # One ordered pass answers every level from SWEEP_MIN_BITS up, for the cost
    # of the largest single search instead of the sum of all of them.  The
    # levels below it are cheap enough to keep on the per-difficulty path.
    swept = {}
    if gpu_ok and SWEEP and max_difficulty > SWEEP_MIN_BITS:
        levels, complete, _ms = backend.sweep(mid, len(challenge), use_le,
                                              max_difficulty)
        if levels is not None and complete:
            swept = levels
        elif levels is not None and log:
            log("    sweep dropped hits (more than 8 per launch); "
                "falling back to one search per difficulty")

    table, zeros, response = {}, {}, {}
    for d in range(1, max_difficulty + 1):
        nonce, source, no_answer = None, "cpu", False
        if d in swept:
            if swept[d] is None:
                # the sweep covered the whole nonce space for this level
                nonce, source, no_answer = None, "none", True
            else:
                nonce, source = swept[d], "swp"
        elif gpu_ok and d >= GPU_MIN_DIFFICULTY:
            rc, candidate, ms = backend.ptx_first_nonce(
                mid, len(challenge), use_le, d, prove=prove)
            if rc == 0:
                nonce, source = candidate, "ptx"
            elif rc == 1:
                # rc=1 means the whole u32 nonce space was scanned.  For
                # difficulty 32 that is normal (~37% of challenges), for lower
                # d it is rare.  Re-scanning those 2**32 nonces on one CPU
                # thread would cost tens of seconds and could not find
                # anything the GPU just missed, so do not.
                nonce, source, no_answer = None, "none", True
            else:
                # rc=-1: a launch or copy failed.  Stop paying for that.
                print(f"  note: anubis_ptx_solve returned rc={rc} after "
                      f"{ms:.0f} ms at d={d}; switching this run to the CPU")
                backend.gpu = False
                gpu_ok = False
        if nonce is None and not no_answer:
            nonce = backend.cpu_first_nonce(hex_challenge, d)

        if nonce is None:               # the whole u32 space, and nothing
            table[d], zeros[d], response[d] = None, None, None
            if log:
                log(f"    d={d:2d} no answer in 2**32 nonces")
            continue

        digest = digest_for(challenge, nonce, use_le)
        bits = leading_zero_bits(digest)
        if bits < d:
            # a GPU answer that does not verify is replaced, never written
            if source in ("ptx", "swp"):
                print(f"  note: PTX nonce {nonce} failed verification at d={d}; "
                      "using the CPU answer")
                backend.gpu = False
                gpu_ok = False
                nonce = backend.cpu_first_nonce(hex_challenge, d)
                digest = digest_for(challenge, nonce, use_le)
                bits = leading_zero_bits(digest)
                source = "cpu"
            if bits < d:
                raise RuntimeError(f"no valid nonce for difficulty {d}")

        table[d], zeros[d], response[d] = nonce, bits, digest.hex()
        if sources is not None:
            sources[d] = source
        if log:
            log(f"    d={d:2d} nonce={nonce:<12d} {source:<3s} "
                f"zeros={bits:2d} {digest.hex()}")

    # A rarer event is found later, so answer[d] >= answer[d-1] always.  If a
    # level answers before the one below it, that backend returned some nonce
    # that merely satisfies d, not the first one: the row is not what it says.
    for d in range(2, max_difficulty + 1):
        if (table.get(d) is not None and table.get(d - 1) is not None
                and table[d] < table[d - 1]):
            print(f"  warning: d={d} nonce={table[d]} < d={d - 1} "
                  f"nonce={table[d - 1]}: {source} answered out of order, "
                  f"so one of them is not the first nonce")
    return table, zeros, response, use_le


# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------


def verify_table(backend: Backend, max_difficulty: int) -> bool:
    challenge = bytes.fromhex(TEST_VECTOR_HEX)
    use_le = use_le_for(challenge)
    print(f"challenge {TEST_VECTOR_HEX}")
    print(f"use_le={int(use_le)}  difficulty 1..{max_difficulty}")
    print("a 32-byte challenge is one SHA-256 block the PTX kernel cannot hash, "
          "so this scan is on the CPU")
    bad, t_start = 0, time.time()
    for d in range(1, max_difficulty + 1):
        t0 = time.time()
        nonce = backend.cpu_first_nonce(TEST_VECTOR_HEX, d)
        digest = digest_for(challenge, nonce, use_le)
        claimed_nonce, claimed_hex = TEST_ANSWERS[d]
        ok = nonce == claimed_nonce and digest.hex() == claimed_hex
        bad += not ok
        print(f"  d={d:2d} nonce={nonce:<12d} zeros={leading_zero_bits(digest):2d} "
              f"{'PASS' if ok else 'FAIL expected ' + str(claimed_nonce)} "
              f"({time.time() - t0:.1f}s)")
        sys.stdout.flush()
    print(f"table: {'PASS' if not bad else f'FAIL ({bad} entries)'} "
          f"in {time.time() - t_start:.0f}s")
    return bad == 0


def probe(backend: Backend, difficulty: int = 20) -> None:
    challenge = hashlib.sha256(b"repeat-check probe").digest()       # 32 bytes
    challenge += hashlib.sha256(b"repeat-check probe 2").digest()    # 64 bytes
    use_le = use_le_for(challenge)
    print(f"engine        : {'gpu' if backend.gpu else 'cpu'}")
    if backend.ptx_info:
        print(f"ptx           : {backend.ptx_info}")
    print(f"backends      : {', '.join(backend.native.backends_available())}")
    print(f"challenge     : {challenge.hex()}  use_le={int(use_le)}")

    if not backend.gpu:
        print("no device: nothing to probe")
        return

    # 1. fixed work, no hit possible: does the loader run at all?
    iv = (ctypes.c_uint32 * 8)(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                               0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
    t0 = time.time()
    rc, _n, ms = backend.ptx_any_nonce(iv, 0, True, 64, (1 << 20) - 1)
    wall = time.time() - t0
    print(f"fixed scan    : rc={rc} {ms:.1f} ms (wall {wall:.2f} s) "
          f"{(1 << 20) / max(ms, 1e-9) / 1e3:.0f} MH/s")

    # 2. the real shape: prefix(64) || nonce, find a hit
    mid = backend.midstate(challenge)
    t0 = time.time()
    rc, nonce, ms = backend.ptx_first_nonce(mid, 64, use_le, difficulty,
                                            prove=False)
    wall = time.time() - t0
    if rc == 0:
        good = leading_zero_bits(digest_for(challenge, nonce, use_le)) >= difficulty
        print(f"prefix64 d={difficulty:<2d}: rc=0 nonce={nonce} {ms:.1f} ms "
              f"(wall {wall:.2f} s) {'verified' if good else 'DID NOT VERIFY'}")
    else:
        print(f"prefix64 d={difficulty:<2d}: rc={rc} {ms:.1f} ms "
              f"(wall {wall:.2f} s) -- no hit")

    # 3. what the library's own dispatch does with the same challenge
    t0 = time.time()
    nonce2, _hex, _ms = backend.native.solve_bits(challenge.hex(), difficulty, 1, 0.0)
    wall = time.time() - t0
    good = leading_zero_bits(digest_for(challenge, nonce2, use_le)) >= difficulty
    print(f"solve_bits    : nonce={nonce2} wall {wall:.2f} s "
          f"{'verified' if good else 'DID NOT VERIFY'} "
          f"(kernel={backend.native.active_kernel()})")


def selftest(backend: Backend) -> bool:
    """Check the block layout the PTX kernel implements, against hashlib."""
    print("selftest: SHA-256 block layout of the PTX kernel")
    ok = True
    challenge = bytes.fromhex(TEST_VECTOR_HEX)

    for nonce, expect in ((1, "45468928bc0d62a4ad4edf1e001b792f"),
                          (3, "1f880b1657ce907deae6da65f87adb41")):
        got = digest_for(challenge, nonce, True).hex()
        good = got.startswith(expect)
        ok &= good
        print(f"  32B nonce={nonce:<3d} {got[:32]}  {'ok' if good else 'FAIL'}")

    prefix = bytes(range(64))
    mid = backend.midstate(prefix)
    for nonce, use_le in ((0, True), (1234567, False), (0xFFFFFFFF, True)):
        block = bytearray(64)
        block[0:4] = nonce_bytes(nonce, use_le)
        block[4] = 0x80
        block[62:64] = ((64 + 4) * 8).to_bytes(2, "big")
        state = compress(list(mid), bytes(block))
        got = b"".join(x.to_bytes(4, "big") for x in state).hex()
        want = hashlib.sha256(prefix + nonce_bytes(nonce, use_le)).hexdigest()
        good = got == want
        ok &= good
        print(f"  64B nonce={nonce:<10d} {'ok' if good else 'FAIL'}")

    for d in (1, 2, 4, 8, 10):
        nonce = backend.cpu_first_nonce(TEST_VECTOR_HEX, d)
        good = nonce == TEST_ANSWERS[d][0]
        ok &= good
        print(f"  vector d={d:<2d} nonce={nonce:<6d} {'ok' if good else 'FAIL'}")

    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def random_challenges(seed: int, count: int, size: int):
    """Deterministic challenge i, so a resumed run sees the same rows."""
    for i in range(count):
        material = hashlib.sha256(f"repeat-check:{seed}:{i}".encode()).digest()
        out = bytearray()
        counter = 0
        while len(out) < size:
            out += hashlib.sha256(material + counter.to_bytes(4, "big")).digest()
            counter += 1
        yield i, bytes(out[:size])


def load_done(path: str) -> set:
    done = set()
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    done.add(json.loads(line)["challenge"])
                except (ValueError, KeyError):
                    continue
    return done


def row_text(groups) -> str:
    parts = [f"[{a}-{b}] nonce={n}" for a, b, n in groups if b > a and n is not None]
    return "  ".join(parts) if parts else "(no repeats)"


def run_random(backend: Backend, args) -> int:
    done = load_done(args.jsonl) if args.resume else set()
    if done:
        print(f"resume: {len(done)} challenges already in {args.jsonl}")

    if args.jsonl:
        meta = args.jsonl + ".meta.json"
        if not os.path.exists(meta):
            prov = backend.provenance()
            prov.update({
                "argv": sys.argv,
                "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "challenges": args.challenges,
                "max_difficulty": args.max_difficulty,
                "seed": args.seed,
                "sweep_min_bits": SWEEP_MIN_BITS,
            })
            with open(meta, "w", encoding="utf-8") as f:
                json.dump(prov, f, indent=1, sort_keys=True)
                f.write("\n")
    out = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else None
    total_pairs = total_repeats = done_count = 0
    lengths: dict = {}
    per_diff = [0] * (args.max_difficulty + 1)
    per_seen = [0] * (args.max_difficulty + 1)   # d-1 and d both answered
    missing_by_d = [0] * (args.max_difficulty + 1)
    t_start = time.time()

    for i, challenge in random_challenges(args.seed, args.challenges,
                                          args.challenge_bytes):
        if challenge.hex() in done:
            continue
        t0 = time.time()
        src = {}
        table, _zeros, response, use_le = build_table(
            backend, challenge, args.max_difficulty, not args.no_prove,
            log=(lambda s: print(s)) if args.verbose else None, sources=src)
        groups = repeat_groups(table, args.max_difficulty)
        repeats = sum(b - a for a, b, _n in groups)
        for a, b, n in groups:
            # a missing difficulty is not a run of one, it is no data at all
            if n is not None:
                lengths[b - a + 1] = lengths.get(b - a + 1, 0) + 1
        comparable = 0
        for d in range(2, args.max_difficulty + 1):
            if table[d] is None or table[d - 1] is None:
                continue
            comparable += 1
            per_seen[d] += 1
            if table[d] == table[d - 1]:
                per_diff[d] += 1
        total_repeats += repeats
        total_pairs += comparable
        done_count += 1

        missing = [d for d in table if table[d] is None]
        for d in missing:
            missing_by_d[d] += 1
        miss = f"  missing={missing}" if missing else ""
        print(f"#{i:06d} {challenge.hex()[:16]}..  repeats={repeats:2d}/"
              f"{args.max_difficulty - 1}  {row_text(groups)}{miss}  "
              f"{time.time() - t0:5.1f}s")
        sys.stdout.flush()

        if out:
            out.write(json.dumps({
                "index": i,
                "challenge": challenge.hex(),
                "use_le": use_le,
                "max_difficulty": args.max_difficulty,
                "table": {str(d): [table[d], response[d]] for d in table},
                "groups": [[a, b] for a, b, _n in groups],
                "repeats": repeats,
                # one letter per difficulty: p = sweep, g = per-difficulty
                # PTX, c = CPU, - = no answer.  A row is checkable without
                # trusting the run that wrote it.
                "source": "".join(
                    {"swp": "p", "ptx": "g", "cpu": "c", "none": "-"}.get(
                        src.get(d), ".") for d in range(1, 33)),
                "engine": "ptx" if backend.gpu else "cpu",
            }) + "\n")
            out.flush()

        avg = (time.time() - t_start) / done_count
        print(f"         {avg:.2f}s/challenge, "
              f"{(args.challenges - i - 1) * avg / 60:.1f} min left")

    if out:
        out.close()

    print()
    print(f"challenges        : {done_count}")
    print(f"adjacent repeats  : {total_repeats}/{total_pairs} = "
          f"{100.0 * total_repeats / max(total_pairs, 1):.2f}%  (theory 50%)")
    print("run length        : observed vs theory (1/2, 1/4, 1/8, ...)")
    runs = sum(lengths.values())
    for length in sorted(lengths)[:8]:
        print(f"  length {length:2d}       : {lengths[length]:6d} "
              f"({100.0 * lengths[length] / runs:5.1f}%)  "
              f"theory {100.0 / 2 ** length:5.1f}%")
    for d in range(2, args.max_difficulty + 1):
        if missing_by_d[d]:
            print(f"no answer at d={d:<2d}: {missing_by_d[d]}/{done_count} "
                  f"challenges ({100.0 * missing_by_d[d] / done_count:.0f}%), "
                  f"left out of the d={d} rate")
    if done_count:
        print("repeat rate by difficulty (d answers with the same nonce as d-1):")
        for d in range(2, args.max_difficulty + 1):
            # the denominator is every challenge that answered at both d-1 and
            # d, not every challenge: d=32 has no answer in ~37% of them
            print(f"  d={d:2d} {100.0 * per_diff[d] / max(per_seen[d], 1):5.1f}%  "
                  f"({per_diff[d]}/{per_seen[d]})")
    return 0


def report(path: str) -> int:
    """Re-read a JSONL written by --jsonl and show the repeats, no hashing."""
    rows, bad = [], 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                bad += 1

    total_pairs = total_repeats = 0
    lengths: dict = {}
    per_diff: dict = {}
    per_seen: dict = {}
    missing_by_d: dict = {}
    for rec in rows:
        maxd = rec["max_difficulty"]
        table = {int(d): v[0] for d, v in rec["table"].items()}
        groups = repeat_groups(table, maxd)
        repeats = sum(b - a for a, b, _n in groups)
        for a, b, n in groups:
            # a missing difficulty is not a run of one, it is no data at all
            if n is not None:
                lengths[b - a + 1] = lengths.get(b - a + 1, 0) + 1
        comparable = 0
        for d in range(2, maxd + 1):
            if table.get(d) is None or table.get(d - 1) is None:
                continue
            comparable += 1
            per_seen[d] = per_seen.get(d, 0) + 1
            per_diff[d] = per_diff.get(d, 0) + (table[d] == table[d - 1])
        total_repeats += repeats
        total_pairs += comparable
        missing = [d for d in table if table[d] is None]
        for d in missing:
            missing_by_d[d] = missing_by_d.get(d, 0) + 1
        miss = f"  missing={missing}" if missing else ""
        print(f"#{rec.get('index', 0):06d} {rec['challenge'][:16]}..  "
              f"repeats={repeats:2d}/{maxd - 1}  {row_text(groups)}{miss}")

    print()
    print(f"challenges        : {len(rows)}" + (f"  ({bad} unreadable lines)" if bad else ""))
    if not rows:
        return 1
    print(f"adjacent repeats  : {total_repeats}/{total_pairs} = "
          f"{100.0 * total_repeats / max(total_pairs, 1):.2f}%  (theory 50%)")
    runs = sum(lengths.values())
    for length in sorted(lengths)[:8]:
        print(f"  run length {length:2d}  : {lengths[length]:6d} "
              f"({100.0 * lengths[length] / runs:5.1f}%)  "
              f"theory {100.0 / 2 ** length:5.1f}%")
    for d in sorted(missing_by_d):
        print(f"no answer at d={d:<2d}: {missing_by_d[d]}/{len(rows)} challenges "
              f"({100.0 * missing_by_d[d] / len(rows):.0f}%), "
              f"left out of the d={d} rate")
    print("repeat rate by difficulty:")
    for d in sorted(per_diff):
        # the denominator is every challenge that answered at both d-1 and d,
        # not every challenge: d=32 has no answer in ~37% of them
        print(f"  d={d:2d} {100.0 * per_diff[d] / max(per_seen.get(d, 0), 1):5.1f}%  "
              f"({per_diff[d]}/{per_seen.get(d, 0)})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="repeated nonces across difficulties 1..32 of one challenge")
    ap.add_argument("--challenges", type=int, default=100,
                    help="random challenges to solve (default 100; 10..100000)")
    ap.add_argument("--max-difficulty", type=int, default=BITS_MAX,
                    help="highest difficulty in bits (default 32)")
    ap.add_argument("--challenge-bytes", type=int, default=CHALLENGE_BYTES,
                    help="randomData size (default 64; the PTX kernel needs a "
                         "multiple of 64 and Anubis sends 64)")
    ap.add_argument("--seed", type=int, default=0xA5B15,
                    help="challenge generator seed (default 0xA5B15)")
    ap.add_argument("--engine", choices=("auto", "gpu", "cpu"), default="auto",
                    help="auto uses anubis_ptx_solve when a device is present")
    ap.add_argument("--jsonl", help="append one JSON line per challenge; also "
                                    "the checkpoint for --resume")
    ap.add_argument("--resume", action="store_true",
                    help="skip the challenges already in --jsonl")
    ap.add_argument("--report", metavar="JSONL",
                    help="show the repeats of an existing --jsonl file")
    ap.add_argument("--no-sweep", action="store_true",
                    help="one search per difficulty instead of the single "
                         "ordered pass that answers all of them at once")
    ap.add_argument("--no-prove", action="store_true",
                    help="skip the capped rescan that proves each PTX first "
                         "hit is minimal (faster; relies on <=8 hits per launch)")
    ap.add_argument("--chunk", type=int, default=0, metavar="NONCES",
                    help="nonces per PTX launch (default: the loader's 2**22; "
                         "2**24 = 16777216 is what SPEED.md's rate was measured "
                         "with, and costs 4x fewer sync round trips)")
    ap.add_argument("--verify-table", action="store_true",
                    help="recompute the shipped 32-byte TEST_ANSWERS table")
    ap.add_argument("--selftest", action="store_true",
                    help="check the SHA-256 block layout against hashlib")
    ap.add_argument("--probe", action="store_true",
                    help="print the backends and time one difficulty")
    ap.add_argument("--verbose", action="store_true",
                    help="print every difficulty row")
    args = ap.parse_args()

    if args.report:
        return report(args.report)

    global CHUNK, SWEEP
    CHUNK = args.chunk
    SWEEP = not args.no_sweep

    backend = Backend(args.engine)
    if backend.gpu:
        print(f"GPU: {backend.ptx_info or 'anubis_ptx_solve'}")
    else:
        print("GPU: none (anubis_ptx_available() is 0); using the CPU backend")
        print("     a full 1..32 challenge takes roughly 30-60 s here; "
              "about 3 s on a T4")

    if args.selftest:
        return 0 if selftest(backend) else 1
    if args.probe:
        probe(backend)
        return 0
    if args.verify_table:
        return 0 if verify_table(backend, args.max_difficulty) else 1

    if args.challenge_bytes % 64 != 0 and backend.gpu:
        print(f"warning: {args.challenge_bytes}-byte challenges are not a "
              "multiple of 64; the PTX kernel cannot hash them, using the CPU")
        backend.gpu = False

    rate = 2.5e9 if backend.gpu else 2.3e8
    sweeping = (backend.gpu and SWEEP and backend.sweep_fn is not None
                and args.max_difficulty > SWEEP_MIN_BITS)
    print(f"plan: {args.challenges} x {args.challenge_bytes}-byte challenges, "
          f"difficulty 1..{args.max_difficulty}, engine="
          f"{'ptx' if backend.gpu else 'cpu'}")
    if sweeping:
        # one ordered pass, so the cost is the largest search, not their sum:
        # it stops at the first d=max_difficulty hit, or after the whole space
        # (~63% of the space on average, 100% when the top level has none)
        work = 0.63 * 2 ** min(args.max_difficulty, 32) + 2 ** SWEEP_MIN_BITS
        print(f"method: one sweep, d={SWEEP_MIN_BITS}..{args.max_difficulty} in a "
              f"single pass; d<{SWEEP_MIN_BITS} per difficulty")
    else:
        work = 2 ** (args.max_difficulty + 1)   # sum of the 2**d first-hit lengths
        if not args.no_prove:
            work *= 2                          # every first hit is proved minimal
        print("method: one search per difficulty")
    print(f"      ~{work:.2e} hashes per challenge, "
          f"~{args.challenges * work / rate / 3600:.2f} h at {rate / 1e9:.1f} GH/s")
    if not sweeping and backend.gpu and 8 * (1 << args.max_difficulty) > 0xFFFFFFFF:
        # 37% of challenges have no 32-bit hit at all; proving that costs the
        # whole space once per challenge, on top of the sum above.
        print(f"      plus ~{0.37 * 2 ** 32:.2e} hashes when d={args.max_difficulty} "
              f"has no answer at all (about 37% of challenges)")
    return run_random(backend, args)


if __name__ == "__main__":
    sys.exit(main())
