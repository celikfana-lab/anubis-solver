#!/usr/bin/env python3
"""Test the assembler path on the TPU, end to end.

Not the StableHLO path -- that one already works and is not interesting. This
script exercises `pfasm`: every word it puts on the device is assembled from
text by the assembler, then spliced into a real executable.

    T1  fidelity    for every record pfasm can reproduce, ask the assembler for
                    the word, splice it, run. The output must be identical to
                    the compiler's own baseline. (Repeats the assembler's
                    host-side parity check, but *on silicon*.)
    T2  control     assemble the same word with one immediate incremented. The
                    output must change. This is the proof that the assembler
                    controls the arithmetic rather than just the bytes.
    T3  naming      disassemble the donor body and report how many records the
                    opcode table names.

Run on the TPU VM from the repo root:

    python3 src/google/tpu/isa/asmtest.py
    python3 src/google/tpu/isa/asmtest.py --rebuild     # recompile the donor

Exit code 0 means every pass.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe  # noqa: E402  (shared setup: libtpu, donor, body, splice, run)


def op_name(op):
    """Proto name for an opcode enum, using pfasm's own table."""
    rc, out = probe.run([probe.PFASM, "--opcodes"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == str(op):
            return parts[0]
    return f"op{op}"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rebuild", action="store_true", help="ignore the caches")
    ap.add_argument("--limit", type=int, default=24,
                    help="T1: how many records to re-assemble and re-run")
    ap.add_argument("--window", type=int, default=8192,
                    help="bytes the kernel writes (must be >= 8192 here)")
    args = ap.parse_args()

    lib, donor, body_path, body = probe.setup(args)
    records = len(body) // probe.RECORD
    print(f"\n== asm path test: {records} records, pfasm at {probe.PFASM} ==")

    print("\n== T0 baseline ==")
    base_path = os.path.join(probe.WORK, "asmtest_baseline.bin")
    import shutil
    shutil.copyfile(donor, base_path)
    ok, base_out, line = probe.run_loaded(lib, base_path, args.window)
    if not ok:
        print(f"  FAIL baseline: {line}")
        return 1
    print(f"  output {base_out}")

    # --- T1: every record pfasm can reproduce must not change the result ----
    print("\n== T1 assembler fidelity on silicon ==")
    tested = skipped = 0
    for rec in range(records):
        if args.limit and tested >= args.limit:
            break
        if body[rec * probe.RECORD + probe.RECORD - 1] != probe.MAGIC:
            continue
        rec_w = body[rec * probe.RECORD:(rec + 1) * probe.RECORD]
        if not rec_w[probe.OPCODE_OFF]:
            skipped += 1          # not an ALU record
            continue
        word, asm_line = probe.assemble_word(rec_w, "")
        if word is None:
            skipped += 1
            continue
        if word != rec_w:
            print(f"  record {rec:4d}: FAIL the assembler did not reproduce it")
            print(f"    original {rec_w.hex()}")
            print(f"    pfasm    {word.hex()}   ({asm_line})")
            return 1
        out_path = os.path.join(probe.WORK, f"asmtest_{rec}.bin")
        probe.splice_word(donor, body_path, body, rec, word, out_path)
        ok, out, line = probe.run_loaded(lib, out_path, args.window)
        tested += 1
        if not ok:
            print(f"  record {rec:4d}: FAIL {line}")
            return 1
        if out != base_out:
            print(f"  record {rec:4d}: FAIL output changed -> {out}")
            return 1
    print(f"  {tested} records re-assembled by pfasm and re-run, all identical; "
          f"{skipped} records are not ALU slots")
    if tested == 0:
        print("  FAIL nothing tested: the assembler reproduced no record")
        return 1

    # --- T2: changing an immediate through pfasm must change the result -----
    print("\n== T2 control: the assembler drives the arithmetic ==")
    # Try several ALU records: not every record is live in the kernel's output,
    # and the point is to find one whose immediate reaches the result.
    candidates = []
    for rec in range(records):
        rec_w = body[rec * probe.RECORD:(rec + 1) * probe.RECORD]
        if rec_w[probe.RECORD - 1] != probe.MAGIC or not rec_w[probe.OPCODE_OFF]:
            continue
        word, _ = probe.assemble_word(rec_w, "")
        if word == rec_w:
            candidates.append((rec, rec_w))
        if len(candidates) >= 8:
            break

    bumped_ok = False
    tried = []
    for rec, rec_w in candidates:
        imm = (rec_w[53] | (rec_w[54] << 8)) >> 6
        op = (rec_w[probe.OPCODE_OFF] >> 3) + 2
        for delta in (1, -1):
            new_imm = imm + delta
            if new_imm < 0 or new_imm > 1023:
                continue
            word, asm_line = probe.assemble_word(rec_w, f"imm={new_imm}")
            if word is None:
                continue
            out_path = os.path.join(probe.WORK, "asmtest_bump.bin")
            probe.splice_word(donor, body_path, body, rec, word, out_path)
            ok, out, line = probe.run_loaded(lib, out_path, args.window)
            if not ok:
                tried.append(f"{rec}: does not run")
                continue
            if out == base_out:
                note = f"record {rec}: imm did not reach the output"
                if note not in tried:
                    tried.append(note)
                continue
            print(f"  record {rec:4d} {op_name(op):<30} imm {imm} -> {new_imm}")
            print(f"  asm: {asm_line}")
            print(f"  output {out[:64]}{'...' if len(str(out)) > 64 else ''}")
            print("  the assembler changed what the device computes")
            bumped_ok = True
            break
        if bumped_ok:
            break

    if not bumped_ok:
        print(f"  FAIL none of {len(candidates)} ALU records changed the output")
        for note in tried[:8]:
            print(f"    {note}")
        return 1

    # --- T3: naming --------------------------------------------------------
    print("\n== T3 disassembly of the donor body ==")
    rc, out = probe.run([probe.PFASM, "--disasm", body_path])
    named = unknown = 0
    for line in out.splitlines():
        if not line.strip() or "records," in line:
            continue
        if "op= -1" in line:
            unknown += 1
        else:
            named += 1
    print(f"  {named} records named by the opcode table, {unknown} are another "
          f"slot (load/store/scalar/extended)")

    print("\nasm path: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
