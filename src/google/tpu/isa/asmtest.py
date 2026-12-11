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

HX = os.path.join(probe.TPU, "hashx_pjrt")
probe.HX = HX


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
    print("\n== T2 the assembler reproduces a program the compiler would make ==")
    # The HashX donor returns a per-lane boolean, so changing one instruction
    # cannot show up in its output (T0 prints all zeroes). Compile a kernel
    # whose output *is* the arithmetic instead, twice, with K and K+1. The two
    # bodies differ in exactly the record holding the immediate; patching that
    # record's immediate through pfasm must make the first program return the
    # second one's answer.
    t2_ok = False
    tmpl = os.path.join(probe.HERE, "alu.mlir.tmpl")
    if not os.path.exists(tmpl):
        print("  SKIP no alu.mlir.tmpl")
    else:
        def compile_k(k_value, tag):
            text = open(tmpl).read().replace("{{K}}", str(k_value))
            mlir = os.path.join(probe.WORK, f"alu_{tag}.mlir")
            with open(mlir, "w") as fh:
                fh.write(text)
            exe = os.path.join(probe.WORK, f"alu_{tag}.bin")
            rc, out = probe.run([probe.HX, "--lib", lib, "--mlir", mlir,
                                 "--serialize", exe])
            return (exe if rc == 0 else None), out

        exe_a, log_a = compile_k(13, "13")
        exe_b, log_b = compile_k(14, "14")
        if exe_a is None or exe_b is None:
            print("  SKIP the K/K+1 kernel did not compile:")
            for line in (log_a + log_b).strip().splitlines()[-6:]:
                print(f"    {line[:160]}")
        else:
            body_a = probe.extract_body(exe_a)
            body_b = probe.extract_body(exe_b)
            differing = [r for r in range(len(body_a) // probe.RECORD)
                         if body_a[r * probe.RECORD:(r + 1) * probe.RECORD]
                         != body_b[r * probe.RECORD:(r + 1) * probe.RECORD]]
            print(f"  K=13 and K=14 differ in {len(differing)} record(s): {differing[:6]}")
            ok, out_a, line = probe.run_loaded(lib, exe_a, args.window)
            if not ok:
                print(f"  FAIL baseline K=13 does not run: {line}")
                return 1
            ok, out_b, line = probe.run_loaded(lib, exe_b, args.window)
            if not ok:
                print(f"  FAIL baseline K=14 does not run: {line}")
                return 1
            print(f"  K=13 output {out_a[:48]}")
            print(f"  K=14 output {out_b[:48]}")
            if out_a == out_b:
                print("  SKIP the two kernels return the same bytes; the output "
                      "does not carry the arithmetic")
            elif not differing:
                print("  SKIP same output but no differing record; nothing to patch")
            else:
                rec = differing[0]
                rec_a = body_a[rec * probe.RECORD:(rec + 1) * probe.RECORD]
                imm = (rec_a[53] | (rec_a[54] << 8)) >> 6
                word, asm_line = probe.assemble_word(rec_a, f"imm={imm + 1}")
                if word is None:
                    print(f"  FAIL pfasm could not assemble it: {asm_line}")
                    return 1
                rec_b = body_b[rec * probe.RECORD:(rec + 1) * probe.RECORD]
                if word == rec_b:
                    print(f"  record {rec}: pfasm's word equals the K=14 compiler word")
                else:
                    print(f"  record {rec}: pfasm's word differs from K=14's record")
                    print(f"    pfasm {word.hex()}")
                    print(f"    K=14  {rec_b.hex()}")
                out_path = os.path.join(probe.WORK, "alu_patched.bin")
                probe.splice_word(exe_a, None, body_a, rec, word, out_path)
                ok, out_p, line = probe.run_loaded(lib, out_path, args.window)
                if not ok:
                    print(f"  FAIL the patched executable does not run: {line}")
                    return 1
                if out_p != out_b:
                    print("  FAIL patched K=13 returned neither K=13 nor K=14 output")
                    print(f"    patched {out_p[:48]}")
                    return 1
                print(f"  asm: {asm_line}")
                print("  patching K=13 with pfasm's word returned the K=14 answer:")
                print(f"    {out_p[:48]}")
                print("  the assembler rebuilt an instruction the compiler emits")
                t2_ok = True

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

    if t2_ok:
        print("\nasm path: PASS")
        return 0
    print("\nasm path: INCOMPLETE -- T1 and T3 ran, but T2 could not prove that "
          "assembler output\n           changes what the device computes")
    return 1


if __name__ == "__main__":
    sys.exit(main())
