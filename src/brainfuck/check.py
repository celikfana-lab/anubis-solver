#!/usr/bin/env python3
"""Known-answer checks for src/brainfuck: hashes and whole Anubis searches."""

import hashlib
import os
import subprocess
import sys

ENGINE = os.environ.get("FASTBF", "./fastbf")
PROG = os.environ.get("SHA256_B", "./sha256.b")


def sh(*args, inp=b"", timeout=600):
    p = subprocess.run([ENGINE, *args, PROG], input=inp,
                       capture_output=True, timeout=timeout)
    if p.returncode not in (0, 1):
        sys.exit(f"{ENGINE} exited {p.returncode}: {p.stderr.decode(errors='replace')}")
    return p


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        for b in range(7, -1, -1):
            if byte & (1 << b):
                return bits
            bits += 1
    return bits


def nonce_bytes(data, nonce):
    order = "little" if data[63] >= 0x80 else "big"
    return nonce.to_bytes(4, order)


def reference(data, difficulty, limit=1 << 18):
    for nonce in range(limit):
        digest = hashlib.sha256(data + nonce_bytes(data, nonce)).digest()
        if leading_zero_bits(digest) >= difficulty:
            return nonce, digest
    raise AssertionError("reference search exhausted")


def main():
    if not os.path.exists(ENGINE) or not os.path.exists(PROG):
        sys.exit("build first: make")

    vectors = [
        bytes(68),
        bytes(range(68)),
        bytes([0xff]) * 68,
        bytes.fromhex("ab" * 64) + b"\x00\x00\x00\x01",
        hashlib.sha256(b"randomData").digest() * 2 + b"\xde\xad\xbe\xef",
    ]
    for msg in vectors:
        want = hashlib.sha256(msg).hexdigest()
        got = sh(inp=msg).stdout.hex()
        if got != want:
            sys.exit(f"sha256({msg.hex()}): got {got}, want {want}")
    print(f"{len(vectors)} digests match hashlib")

    # Whole Anubis searches, both nonce byte orders, checked against hashlib.
    data_be = hashlib.sha256(b"brainfuck/be").digest() * 2       # last byte < 0x80
    data_le = data_be[:63] + b"\x90"                              # last byte >= 0x80
    for name, data, difficulty in (("be", data_be, 4), ("be", data_be, 6),
                                   ("le", data_le, 4)):
        nonce, digest = reference(data, difficulty)
        p = sh("--anubis", data.hex(), "--difficulty", str(difficulty), "--quiet",
               timeout=3600)
        lines = p.stdout.decode().split()
        if lines[:2] != ["nonce", str(nonce)]:
            sys.exit(f"{name}/d{difficulty}: got {lines[:2]}, want nonce {nonce}")
        if lines[2] != digest.hex():
            sys.exit(f"{name}/d{difficulty}: digest {lines[2]} != {digest.hex()}")
        print(f"anubis {name} difficulty {difficulty}: nonce {nonce}, digest ok")

    print("all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
