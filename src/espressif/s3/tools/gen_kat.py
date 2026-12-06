#!/usr/bin/env python3
"""Regenerate the Anubis sha256 known answers for the ESP32-S3 port.

The output is the body of ANUBIS_KATS[] in main/anubis_core.c. It is generated
with hashlib from the same construction the firmware uses:

    raw_challenge || uint32_nonce
    nonce LE when raw[-1] >= 0x80, BE otherwise

Do not hash the manually padded block with hashlib: hashlib pads its input
again, so `hashlib.sha256(padded_block)` is a different message. Hash the
unpadded message; the firmware's one-block path builds the same padding the
hashlib implementation does internally.

    python3 tools/gen_kat.py
"""
from __future__ import annotations

import hashlib


def message(raw: bytes, nonce: int) -> bytes:
    le = bool(raw) and raw[-1] >= 0x80
    msg = raw + nonce.to_bytes(4, "little" if le else "big")
    assert len(msg) <= 55, "raw challenge does not fit one block"
    return msg


def digest(raw: bytes, nonce: int) -> str:
    return hashlib.sha256(message(raw, nonce)).hexdigest()


VECTORS = [
    ("32-byte/BE/nonce 0", bytes(range(32)), 0),
    ("32-byte/BE/nonce 0x12345678", bytes(range(32)), 0x12345678),
    ("32-byte/LE/nonce 0x12345678", bytes(range(31)) + b"\x9f", 0x12345678),
    ("4-byte/BE/nonce 0xdeadbe7f", b"\xde\xad\xbe\x7f", 0xDEADBE7F),
    ("4-byte/LE/nonce 0xdeadbeef", b"\xde\xad\xbe\xef", 0xDEADBEEF),
    ("5-byte/BE/nonce 0x01020304", b"\x01\x02\x03\x04\x05", 0x01020304),
    ("5-byte/LE/nonce 0x01020304", b"\x01\x02\x03\x04\x85", 0x01020304),
    ("51-byte/BE/nonce 0xaabbccdd", bytes(range(51)), 0xAABBCCDD),
    (
        "51-byte/LE/nonce 0xaabbccdd",
        bytes(range(50)) + b"\xb2",
        0xAABBCCDD,
    ),
    ("empty/BE/nonce 1", b"", 1),
]


def c_bytes(raw: bytes) -> str:
    if not raw:
        return "0"
    parts = [f"0x{b:02x}" for b in raw]
    lines = []
    for i in range(0, len(parts), 12):
        lines.append(", ".join(parts[i : i + 12]))
    return ",\n        ".join(lines)


def main() -> None:
    for name, raw, nonce in VECTORS:
        print(f'    {{ "{name}",')
        print(f"      {{ {c_bytes(raw)} }},")
        print(
            f"      {len(raw)}, {int(bool(raw) and raw[-1] >= 0x80)}, "
            f"0x{nonce:08x}u,"
        )
        print(f'      "{digest(raw, nonce)}" }},')
        print()

    raw = bytes(range(32))
    for nonce in range(1 << 20):
        value = digest(raw, nonce)
        if value.startswith("00"):
            print(f"# first 8-bit nonce for 32-byte BE: {nonce}")
            print(f"# digest: {value}")
            break


if __name__ == "__main__":
    main()
