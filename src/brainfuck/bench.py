#!/usr/bin/env python3
"""Time the Brainfuck SHA-256 through fastbf."""

import os
import re
import subprocess

ENGINE = os.environ.get("FASTBF", "./fastbf")
PROG = os.environ.get("SHA256_B", "./sha256.b")
REPS = int(os.environ.get("REPS", "20"))


def main():
    msg = bytes(range(68))
    p = subprocess.run([ENGINE, "--stats", "--repeat", str(REPS), PROG],
                       input=msg, capture_output=True, timeout=600)
    m = re.search(r"([\d.]+) ms/hash, ([\d.]+) Mops/s", p.stderr.decode())
    if not m:
        raise SystemExit(p.stderr.decode())
    size = os.path.getsize(PROG)
    print(f"program      {size / 1e6:.1f} MB")
    print(f"{REPS} hashes     {float(m.group(1)):.3f} ms/hash")
    print(f"engine       {float(m.group(2)):.1f} Mops/s (run-length ops)")
    print("message      68-byte Anubis randomData||nonce, two compressions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
