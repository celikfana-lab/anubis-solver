#!/usr/bin/env python3
"""Name the ALU records of a TensorCore program body with the real opcode table.

The table in pf_opcodes.json is not a guess: it was carved out of the protobuf
descriptor tables inside libtpu.so (the message and field names are plain
strings in the binary) by the libtpu-rs project, and the opcode numbering has
been verified 8/8 against silicon by patching real bodies and reading the
results back.

Encoding facts this relies on (all measured, see ISA_HANDOFF_V5E.md):

    record   = 64 bytes, byte 63 == 0x55
    opcode   = byte 37 >> 3, and enum == opcode + 2
    x reg    = high nibble of byte 34
    imm      = bytes 53..54, value = imm16 >> 6

So `add` is byte 37 = 0x18 -> 3 -> enum 5 -> vector_integer_add.

Usage:
    ./pf_ops.py --table                 # every opcode of every slot
    ./pf_ops.py --table alu             # one slot
    ./pf_ops.py --name BODY.bin         # histogram of ALU ops in a raw body
    ./pf_ops.py --name BODY.bin -v      # per-record listing
    ./pf_ops.py --name BODY.bin --diff OTHER.bin   # records that differ
"""

import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "pf_opcodes.json")
RECORD = 64
OPCODE_BIAS = 2          # encoded opcode = enum - 2
MAGIC = 0x55

SLOT_ALIASES = {
    "alu": "tensorcore_vector_alu.proto",
    "extended": "tensorcore_vector_extended.proto",
    "scalar": "tensorcore_scalar_alu.proto",
    "load": "tensorcore_vector_load.proto",
    "store": "tensorcore_vector_store.proto",
    "result": "tensorcore_vector_result.proto",
    "dma": "tensorcore_dma.proto",
    "scalarvec": "tensorcore_vector_scalar.proto",
    "immediates": "tensorcore_immediates.proto",
}


def load_table():
    with open(TABLE) as f:
        return json.load(f)


def slot_table(name):
    slots = load_table()["slots"]
    key = SLOT_ALIASES.get(name, name)
    if key not in slots:
        raise SystemExit(f"unknown slot {name!r}; have {sorted(slots)}")
    return {int(k): v for k, v in slots[key].items()}


def name_alu(byte37, table):
    """Return (enum, mnemonic) for an ALU record, or (None, None)."""
    if not byte37:
        return None, None
    enum = (byte37 >> 3) + OPCODE_BIAS
    return enum, table.get(enum)


def read_body(path):
    with open(path, "rb") as f:
        body = f.read()
    if len(body) % RECORD:
        raise SystemExit(f"{path}: {len(body)} bytes is not a multiple of {RECORD}")
    return [body[i:i + RECORD] for i in range(0, len(body), RECORD)]


def cmd_table(args):
    slots = load_table()["slots"]
    for key in sorted(slots):
        if args.slot and SLOT_ALIASES.get(args.slot, args.slot) != key:
            continue
        print(f"# {key}  ({len(slots[key])} ops)")
        for num, mnemonic in sorted(((int(k), v) for k, v in slots[key].items())):
            print(f"  {num:3d}  (enc {num - OPCODE_BIAS:3d})  {mnemonic}")
        print()


def cmd_name(args):
    table = slot_table(args.slot)
    recs = read_body(args.path)
    bad = [i for i, r in enumerate(recs) if r[63] != MAGIC]
    if bad:
        print(f"warning: {len(bad)} records do not end in 0x{MAGIC:02x} "
              f"(first at {bad[0]})", file=sys.stderr)

    names = []
    for r in recs:
        enum, mnemonic = name_alu(r[37], table)
        names.append(mnemonic or ("(no alu slot)" if not r[37] else f"?{enum}"))

    if args.diff:
        other = read_body(args.diff)
        if len(other) != len(recs):
            print(f"note: lengths differ ({len(recs)} vs {len(other)})", file=sys.stderr)
        width = min(len(recs), len(other))
        changed = [i for i in range(width) if recs[i] != other[i]]
        print(f"{len(changed)} of {width} records differ")
        for i in changed[:args.limit or 40]:
            print(f"  {i:4d}  {names[i]:34s} vs {name_alu(other[i][37], table)[1]}")
        return

    if args.verbose:
        for i, mnemonic in enumerate(names):
            print(f"  {i:4d}  byte37=0x{recs[i][37]:02x}  x={(recs[i][34] >> 4) & 0xf}  "
                  f"imm16={(recs[i][53] | (recs[i][54] << 8)) >> 6:5d}  {mnemonic}")
        return

    hist = collections.Counter(names)
    total = sum(n for k, n in hist.items() if k != "(no alu slot)")
    print(f"{args.path}: {len(recs)} records, {total} carry an ALU op, "
          f"{len(recs) - total} do not")
    for mnemonic, count in hist.most_common():
        print(f"  {count:4d}  {mnemonic}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--table", nargs="?", const="", metavar="SLOT",
                    help="dump the opcode table (optionally for one slot)")
    ap.add_argument("--name", metavar="BODY.bin", help="name a raw body file")
    ap.add_argument("--slot", default="alu", help="slot table to use (default: alu)")
    ap.add_argument("--diff", metavar="OTHER.bin", help="list records differing from this body")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    if args.table is not None:
        args.slot = args.table or None
        cmd_table(args)
    elif args.name:
        args.path = args.name
        cmd_name(args)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
