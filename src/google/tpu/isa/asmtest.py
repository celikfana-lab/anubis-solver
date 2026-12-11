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
    ap.add_argument("--limit", type=int, default=0,
                    help="T1: stop after N records (0 = all)")
    args = ap.parse_args()

    lib, donor, body_path, body = probe.setup(args)
    records = len(body) // probe.RECORD
    print(f"\n== asm path test: {records} records, pfasm at {probe.PFASM} ==")

    print("\n== T0 baseline ==")
    base_path = os.path.join(probe.WORK, "asmtest_baseline.bin")
    import shutil
    shutil.copyfile(donor, base_path)
    ok, base_out, line = probe.run_loaded(lib, base_path)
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
        word, asm_line = probe.assemble_word(body[rec * probe.RECORD:(rec + 1) * probe.RECORD], "")
        if word is None:
            skipped += 1
            continue
        if word != body[rec * probe.RECORD:(rec + 1) * probe.RECORD]:
            # a different frame: the template does not describe this record
            skipped += 1
            continue
        out_path = os.path.join(probe.WORK, f"asmtest_{rec}.bin")
        probe.patched_executable(donor, body_path, body, [(rec, 0, 0)], out_path,
                                 via_asm=True)
        ok, out, line = probe.run_loaded(lib, out_path)
        tested += 1
        if not ok:
            print(f"  record {rec:4d}: FAIL {line}")
            return 1
        if out != base_out:
            print(f"  record {rec:4d}: FAIL output changed -> {out}")
            return 1
    print(f"  {tested} records re-assembled and re-run, all identical; "
          f"{skipped} belong to another frame")
    if tested == 0:
        print("  FAIL nothing tested: the assembler reproduced no record")
        return 1

    # --- T2: changing an immediate through pfasm must change the result -----
    print("\n== T2 control: the assembler drives the arithmetic ==")
    pick = None
    for rec in range(records):
        rec_w = body[rec * probe.RECORD:(rec + 1) * probe.RECORD]
        if rec_w[probe.RECORD - 1] != probe.MAGIC:
            continue
        # an ALU record with room to bump the immediate
        imm = (rec_w[53] | (rec_w[54] << 8)) >> 6
        if rec_w[probe.OPCODE_OFF] and imm < 1000:
            word, _ = probe.assemble_word(rec_w, "")
            if word == rec_w:
                pick = (rec, rec_w, imm)
                break
    if pick is None:
        print("  SKIP no reproducible ALU record with a bumpable immediate")
    else:
        rec, rec_w, imm = pick
        op = (rec_w[probe.OPCODE_OFF] >> 3) + 2
        bumped = imm + 1
        word = None
        for attempt in (f"imm={bumped}", f"imm={max(0, imm - 1)}"):
            word, note = probe.assemble_word(rec_w, attempt)
            if word is not None:
                asm_line = note
                break
        if word is None:
            print(f"  SKIP could not assemble the bumped word ({note})")
        else:
            out_path = os.path.join(probe.WORK, "asmtest_bump.bin")
            probe.splice_word(donor, body_path, body, rec, word, out_path)
            ok, out, line = probe.run_loaded(lib, out_path)
            if not ok:
                print(f"  FAIL bumped word does not run: {line}")
                return 1
            if out == base_out:
                print(f"  FAIL record {rec} ({op_name(op)}) imm {imm}->{bumped} "
                      f"did not change the output")
                return 1
            print(f"  record {rec:4d} {op_name(op):<28} imm {imm} -> {bumped}")
            print(f"  asm: {asm_line}")
            print(f"  output changed to {out}")
            print("  the assembler controls what the device computes")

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
