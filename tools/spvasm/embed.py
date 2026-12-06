#!/usr/bin/env python3
"""Embed one .spv blob as a C header, in the format the Vulkan host expects."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--spv", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--symbol", required=True)
    ap.add_argument("--source", required=True, help="checked-in .spvasm path")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    data = Path(args.spv).read_bytes()
    words = [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]
    lines = ["    " + ", ".join(f"0x{w:08x}" for w in words[i:i + 8]) + ","
             for i in range(0, len(words), 8)]
    header = (
        f"/* Generated from {args.source} by tools/build_vulkan_spvasm.sh — do not edit. */\n"
        f"static const unsigned int {args.symbol}[] = {{\n"
        + "\n".join(lines)
        + "\n};\n"
        + f"static const unsigned long {args.symbol}_bytes = {len(data)}ul;\n"
    )
    out = Path(args.out)
    if args.check:
        old = out.read_text() if out.exists() else ""
        if old != header:
            print(f"stale: {out} (assemble/embed from {args.source})")
            return 1
        print(f"ok: {out}")
        return 0
    out.write_text(header)
    print(f"wrote {out} ({len(data)} bytes of SPIR-V)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
