#!/usr/bin/env python3
"""Export one HashX case from a hx_vectors.hex file in chipctl text format.

    tools/export_hashx_program.py vectors/hx_vectors.hex 0 > vectors/hx_prog0.txt

Format read by card/sdk/anubis_chipctl.c:

    k0
    k1
    k2
    k3
    ninstr tries
    2048 dword lines

Each case in hx_vectors.hex is 2058 64-bit words: 4 keys, ninstr, nonce,
2048 program dwords, 4 expected tag words.
"""
import sys
from pathlib import Path

CASE = 2058


def main():
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "vectors/hx_vectors.hex")
    case = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    vals = [int(line.strip(), 16) for line in path.read_text().splitlines() if line.strip()]
    base = case * CASE
    if base + CASE > len(vals):
        sys.exit(f"{path}: no case {case}")
    keys = vals[base:base + 4]
    ninstr = vals[base + 4]
    nonce = vals[base + 5]
    prog = vals[base + 6:base + 6 + 2048]
    tag = vals[base + 2054:base + 2058]

    out = []
    out += [f"{k:016x}" for k in keys]
    out.append(f"{ninstr} 1")
    out += [f"{w:08x}" for w in prog]
    sys.stdout.write("\n".join(out) + "\n")
    print(f"# case {case}: nonce={nonce} tag=" +
          "".join(f"{w:016x}" for w in tag), file=sys.stderr)


if __name__ == "__main__":
    main()
