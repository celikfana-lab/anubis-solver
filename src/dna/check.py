#!/usr/bin/env python3
"""Known-answer checks for src/dna: hashes, DNA domains and Anubis searches."""

import hashlib
import os
import subprocess
import sys

ENGINE = os.environ.get("SIMDNA", "./simdna")
CIRCUIT = os.environ.get("DNA_CIRCUIT", "./sha256.dna")

N_INPUT_WIRES = 2 + 68 * 8 * 2


def circuit_gate_count(path):
    with open(path, "rb") as fh:
        header = fh.read(20)
    if header[:4] != b"DNA1":
        raise ValueError("not a DNA1 circuit")
    return int.from_bytes(header[8:12], "little")


def sh(*args, inp=b"", timeout=600):
    p = subprocess.run([ENGINE, *args], input=inp, capture_output=True, timeout=timeout)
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


def reference(data, difficulty, limit=1 << 20):
    for nonce in range(limit):
        digest = hashlib.sha256(data + nonce_bytes(data, nonce)).digest()
        if leading_zero_bits(digest) >= difficulty:
            return nonce, digest
    raise AssertionError("reference search exhausted")


def check_domains():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import gen_dna

    n = N_INPUT_WIRES + circuit_gate_count(CIRCUIT)
    seen = set()
    for wire in range(n):
        seq = gen_dna.dna_domain(wire)
        assert len(seq) == 20, (wire, seq)
        assert seq.startswith("AC"), (wire, seq)
        assert "GT" not in seq, (wire, seq)
        assert seq not in seen, f"duplicate domain at wire {wire}"
        seen.add(seq)
        rc = gen_dna.revcomp(seq)
        assert rc.endswith("GT") and rc not in seen, (wire, seq, rc)
    print(f"{n} wire domains are unique 20-mers with no reverse-complement collision")


def main():
    if not os.path.exists(ENGINE) or not os.path.exists(CIRCUIT):
        sys.exit("build first: make")

    check_domains()

    vectors = [
        bytes(68),
        bytes(range(68)),
        bytes([0xff]) * 68,
        bytes.fromhex("ab" * 64) + b"\x00\x00\x00\x01",
        hashlib.sha256(b"randomData").digest() * 2 + b"\xde\xad\xbe\xef",
    ]
    for msg in vectors:
        want = hashlib.sha256(msg).hexdigest()
        got = sh("hash", CIRCUIT, inp=msg).stdout.decode().strip()
        if got != want:
            sys.exit(f"sha256({msg.hex()}): got {got}, want {want}")
    print(f"{len(vectors)} digests match hashlib")

    data_be = hashlib.sha256(b"dna/be").digest() * 2
    data_le = data_be[:63] + b"\x90"
    for name, data, difficulty in (("be", data_be, 6), ("le", data_le, 6),
                                   ("be", data_be, 12)):
        nonce, digest = reference(data, difficulty)
        p = sh("anubis", CIRCUIT, "--data", data.hex(), "--difficulty", str(difficulty),
               "--quiet", timeout=3600)
        lines = p.stdout.decode().split()
        if lines[:2] != ["nonce", str(nonce)]:
            sys.exit(f"{name}/d{difficulty}: got {lines[:2]}, want nonce {nonce}")
        if lines[2] != digest.hex():
            sys.exit(f"{name}/d{difficulty}: digest {lines[2]} != {digest.hex()}")
        print(f"anubis {name} difficulty {difficulty}: nonce {nonce}, digest ok")

    # an exhausted range must say so with exit status 1, not hang or invent a hit
    data = bytes.fromhex("00" * 64)
    p = sh("anubis", CIRCUIT, "--data", data.hex(), "--difficulty", "256",
           "--start", "7", "--count", "3", "--quiet")
    if p.returncode != 1 or p.stdout:
        sys.exit(f"exhausted range: rc={p.returncode}, stdout={p.stdout!r}")
    print("exhausted range reports no hit with status 1")

    print("all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
