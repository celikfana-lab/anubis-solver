#!/usr/bin/env python3
"""Correctness checks for the raw-3.15-bytecode Python tier."""
from __future__ import annotations

import ctypes
import hashlib
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))


def load():
    import anubis315
    return anubis315


def load_lib():
    lib = ctypes.CDLL(str(ROOT / "libanubis_solver.so"))
    lib.hashx_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                               ctypes.POINTER(ctypes.c_void_p),
                               ctypes.POINTER(ctypes.c_size_t)]
    lib.hashx_hash.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                               ctypes.c_ulonglong, ctypes.c_char_p]
    lib.hashx_free.argtypes = [ctypes.c_void_p]
    lib.argon2id_hash_raw.argtypes = [
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_size_t]
    lib.argon2id_hash_raw.restype = ctypes.c_int
    return lib


def c_hashx(lib, data: bytes, nonce: int) -> bytes:
    st = ctypes.c_void_p()
    size = ctypes.c_size_t()
    assert lib.hashx_init(data, len(data), ctypes.byref(st), ctypes.byref(size)) == 0
    out = (ctypes.c_ubyte * 32)()
    lib.hashx_hash(st, size, nonce, ctypes.cast(out, ctypes.c_char_p))
    lib.hashx_free(st)
    return bytes(out)


def c_argon2(lib, data: bytes, nonce: int) -> bytes:
    salt = nonce.to_bytes(8, "little" if data[-1] >= 128 else "big")
    out = (ctypes.c_ubyte * 32)()
    rc = lib.argon2id_hash_raw(2, 19456, 1, data, len(data), salt, 8, out, 32)
    assert rc == 0
    return bytes(out)


def audit_bytecode() -> int:
    """Every emitted opcode must be a base 3.15 opcode with its exact cache slots."""
    import marshal
    import opcode
    import types
    raw = (HERE / "anubis315.pyc").read_bytes()
    root = marshal.loads(raw[16:])
    used = set()

    def walk(code):
        data = code.co_code
        pos = 0
        while pos < len(data):
            op = data[pos]
            name = opcode.opname[op]
            if op not in opcode.opmap.values():
                raise AssertionError(f"{code.co_name}: non-base opcode {name} at {pos}")
            used.add(name)
            caches = opcode._inline_cache_entries.get(name, 0)
            for k in range(caches):
                if data[pos + 2 + 2 * k] or data[pos + 2 + 2 * k + 1]:
                    raise AssertionError(f"{code.co_name}: nonzero cache after {name}")
            pos += 2 * (1 + caches)
        if pos != len(data):
            raise AssertionError(f"{code.co_name}: instruction stream does not end on a boundary")
        for const in code.co_consts:
            if isinstance(const, types.CodeType):
                walk(const)

    walk(root)
    return len(used)


def main() -> int:
    a = load()
    n_ops = audit_bytecode()
    print(f"import anubis315: ok ({pathlib.Path(a.__file__).name}); "
          f"{n_ops} base 3.15 opcodes, all cache slots valid")
    # --- SHA-256 tier ---
    data = bytes(range(64))
    for nonce in (0, 1, 12345, 0xFFFFFFFF):
        le = data[-1] >= 0x80
        exp = hashlib.sha256(data + nonce.to_bytes(
            4, "little" if le else "big")).digest()
        assert a.sha256_hash(data, nonce) == exp, ("sha256_hash", nonce)
    n, d = a.sha256_solve(data, 8, 0, 100000)
    assert d == hashlib.sha256(data + n.to_bytes(4, "big")).digest()
    assert int.from_bytes(d[:1], "big") == 0
    print(f"sha256: hash vectors + solve d=8 at nonce {n}: ok")

    # --- fast / slow ---
    chal = b"0123456789abcdef0123456789abcdef"
    for nonce in (0, 7, 250):
        assert a.fast_hash(chal, nonce) == hashlib.sha256(chal + str(nonce).encode()).digest()
    n, d = a.fast_solve(chal, 2, 0, 20000)
    assert d == hashlib.sha256(chal + str(n).encode()).digest()
    assert int.from_bytes(d[:1], "big") >> 4 == 0
    assert a.slow_hash(chal, 5) == a.fast_hash(chal, 5)
    print(f"fast/slow: hash vectors + solve d=2 at nonce {n}: ok")

    # --- meatrider ---
    sys.path.insert(0, str(ROOT / "tools"))
    import meatrider_ref as mr
    rd = bytes(range(32))
    for diff in (1, 8, 11, 20):
        for nonce in (0, 1, 123456):
            assert a.meatrider_hash(rd, diff, nonce) == mr.digest(rd, diff, nonce)
    n, d = a.meatrider_solve(rd, 8, 0, 10000)
    assert d == mr.digest(rd, 8, n)
    print(f"meatrider: hash vectors + solve d=8 at nonce {n}: ok")

    # --- HashX + Argon2id (against the C library) ---
    try:
        lib = load_lib()
    except OSError as exc:
        print(f"HashX/Argon2id: SKIP (cannot load {ROOT / 'libanubis_solver.so'}: {exc})")
        return 0
    hx_data = bytes.fromhex(
        "6a1f8c2e4d0b9a7f3c5e2d1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d")
    for nonce in (0, 1, 12345, (1 << 64) - 1):
        assert a.hashx_hash(hx_data, nonce) == c_hashx(lib, hx_data, nonce), ("hashx", nonce)
    n, d = a.hashx_solve(hx_data, 8, 0, 5000)
    assert d == c_hashx(lib, hx_data, n)
    print(f"hashx: hash vectors + solve d=8 at nonce {n}: ok")
    ar_data = bytes(range(32))
    t0 = time.perf_counter()
    got = a.argon2id_hash(ar_data, 12345)
    dt = time.perf_counter() - t0
    assert got == c_argon2(lib, ar_data, 12345)
    print(f"argon2id: hash vector (m=19456 KiB, t=2): ok ({dt:.1f} s for this pure-bytecode hash)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
