#!/usr/bin/env python3
"""mkfirm.py - pack the two bare-metal ELF payloads into a 3DS FIRM.

The 3DS FIRM header (3dbrew "FIRM", offsets 0x000..0x1FF):

    0x000  "FIRM"
    0x004  boot priority (0)
    0x008  ARM11 entrypoint
    0x00C  ARM9 entrypoint
    0x010  0x30 reserved
    0x040  4 x 0x30 section headers
             +0x00 offset
             +0x04 load address
             +0x08 size
             +0x0C copy method (0 NDMA, 1 XDMA, 2 CPU)
             +0x10 SHA-256 of the section
    0x100  0x100 RSA-2048 signature (zero here; boot9strap patches the check)

The ARM9 section uses NDMA, the ARM11 section XDMA, the same pair firmtool
uses for a two-section FIRM. Sections start at 0x200 and are 0x200-aligned.

Part of anubis-solver; MIT, see LICENSE.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

ARM9_ADDR = 0x08006000
ARM11_ADDR = 0x1FF80000
COPY_NDMA = 0
COPY_XDMA = 1


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def build(arm9: bytes, arm11: bytes, arm9_entry: int, arm11_entry: int) -> bytes:
    header = bytearray(0x200)
    header[0:4] = b"FIRM"
    struct.pack_into("<I", header, 0x04, 0)
    struct.pack_into("<I", header, 0x08, arm11_entry)
    struct.pack_into("<I", header, 0x0C, arm9_entry)

    payload = bytearray()
    base = 0x200
    for index, (blob, addr, copy_method) in enumerate(
        ((arm9, ARM9_ADDR, COPY_NDMA), (arm11, ARM11_ADDR, COPY_XDMA))
    ):
        # boot9strap's FIRM check requires size and offset to be 0x200-aligned
        # (checkFirmHeader: section->offset & 0x1FF, section->size & 0x1FF).
        # The padding is part of the section and part of its hash.
        blob = blob + b"\0" * (align(len(blob), 0x200) - len(blob))
        offset = base + len(payload)
        struct.pack_into("<IIII", header, 0x40 + index * 0x30, offset, addr, len(blob), copy_method)
        header[0x40 + index * 0x30 + 0x10 : 0x40 + index * 0x30 + 0x30] = hashlib.sha256(blob).digest()
        payload += blob

    # The remaining two section headers stay zero.
    return bytes(header) + bytes(payload)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--arm9", required=True, type=Path, help="arm9 flat binary")
    ap.add_argument("--arm11", required=True, type=Path, help="arm11 flat binary")
    ap.add_argument("--out", required=True, type=Path, help="output .firm")
    ap.add_argument("--arm9-entry", type=lambda s: int(s, 0), default=ARM9_ADDR)
    ap.add_argument("--arm11-entry", type=lambda s: int(s, 0), default=ARM11_ADDR)
    args = ap.parse_args()

    arm9 = args.arm9.read_bytes()
    arm11 = args.arm11.read_bytes()
    if not arm9 or not arm11:
        raise SystemExit("empty section")
    if len(arm9) > 0x80000:
        raise SystemExit("arm9 section is over the 512 KiB AHB RAM limit")
    if len(arm11) > 0x7F000:
        raise SystemExit("arm11 section does not fit below the 0x1FFFF000 mailbox")

    firm = build(arm9, arm11, args.arm9_entry, args.arm11_entry)

    # The checks boot9strap's checkFirmHeader()/checkSectionHashes() make,
    # repeated here so a bad header fails at build time instead of on a
    # console with a black screen.
    assert firm[0:4] == b"FIRM"
    assert struct.unpack_from("<I", firm, 0x0C)[0] != 0
    for index in range(4):
        off, addr, size, _copy, = struct.unpack_from("<IIII", firm, 0x40 + index * 0x30)
        if size == 0:
            continue
        assert off >= 0x200 and off % 0x200 == 0
        assert size % 0x200 == 0
        assert addr % 4 == 0
        assert firm[0x40 + index * 0x30 + 0x10 : 0x40 + index * 0x30 + 0x30] == hashlib.sha256(
            firm[off : off + size]
        ).digest()
    assert ARM9_ADDR <= args.arm9_entry < ARM9_ADDR + len(arm9)
    assert ARM11_ADDR <= args.arm11_entry < ARM11_ADDR + len(arm11)
    print("boot9strap FIRM header checks: pass")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(firm)
    print(
        f"{args.out}: arm9 {len(arm9)} bytes @ {args.arm9_entry:#x}, "
        f"arm11 {len(arm11)} bytes @ {args.arm11_entry:#x}, "
        f"{len(firm)} bytes total"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
