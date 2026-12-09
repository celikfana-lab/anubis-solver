#!/usr/bin/env python3
"""make_mascot.py - turn the anti-anti-ai mascot into a top-screen framebuffer.

The 3DS top LCD is 400x240 and its PDC scans a BGR8 buffer rotated 90 degrees:
framebuffer byte offset for screen pixel (x, y) is
`(x * 240 + (239 - y)) * 3`. This writes the mascot in that order, on a white
canvas (the source has a white studio background), so the ARM11 can memcpy the
file straight into the PDC buffer.

    python3 tools/make_mascot.py ../../../mascot/anti-anti-ai.png assets/mascot.bin

`make mascot` runs exactly that. The generated 288,000-byte file is checked in,
so a normal build does not need Pillow.

Part of anubis-solver; MIT, see LICENSE.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image

TOP_W = 400
TOP_H = 240


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--preview", type=Path, help="also write the composited PNG")
    args = ap.parse_args()

    image = Image.open(args.source).convert("RGB")
    scale = TOP_H / image.height
    width = max(1, round(image.width * scale))
    image = image.resize((width, TOP_H), Image.LANCZOS)

    canvas = Image.new("RGB", (TOP_W, TOP_H), (255, 255, 255))
    canvas.paste(image, ((TOP_W - width) // 2, 0))

    if args.preview is not None:
        canvas.save(args.preview)

    pixels = canvas.load()
    out = bytearray(TOP_W * TOP_H * 3)
    for y in range(TOP_H):
        for x in range(TOP_W):
            r, g, b = pixels[x, y]
            off = (x * TOP_H + (TOP_H - 1 - y)) * 3
            out[off + 0] = b
            out[off + 1] = g
            out[off + 2] = r

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out)
    print(f"{args.output}: {len(out)} bytes ({TOP_W}x{TOP_H} BGR8, PDC order)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
