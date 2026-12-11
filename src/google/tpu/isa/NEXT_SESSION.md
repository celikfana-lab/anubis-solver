# Next session: TPU v5e assembly — state and next moves

Written 2026-12-11 at the end of a session that took the assembler from "writes
one word" to "writes a word the device executes". Read this first; the older
`ISA_HANDOFF_V5E.md` has the field-level detail.

Repo: `github.com/celikfana-lab/anubis-solver`
Branches (both always pushed together):
`colab-tpu-test` and `CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld`
Last commit at hand-off: `ab4b456`

Device: Colab, TPU v5e1, libtpu `0.0.54`, `libtpu.so` at
`/usr/local/lib/python3.13/dist-packages/libtpu/libtpu.so`.

---

## 1. What is proven on silicon (do not re-derive)

| fact | evidence |
|---|---|
| word = 64 bytes, byte 63 = `0x55` on all records | counting over 4,624 records |
| opcode = `((enum-2) << 3) \| f3` in byte 37, `f3` = low 3 bits | patched, re-loaded, output read back |
| immediate = bytes 53..54, `value << 6` in the top 10 bits | same |
| x operand = high nibble of byte 34 | measured |
| opcode table: 386 ops (vxc), 131 in the ALU slot | carved from libtpu's descriptor tables, **8/8 validated** against the silicon |
| The assembler reproduces the compiler's word exactly | `op=5 imm=14` == the K=14 record, byte for byte |
| **A spliced assembler word changes what the device computes** | patching K=13 with `pfasm`'s word returned K=14's answer (`0d 0e 0f` -> `0e 0f 10`) |
| libtpu verifies Riegeli chunk hashes | stale-hash patch -> `Failed to read proto merge record ... split proto` |
| the PyPI hasher is `highwayhash-cffi` (plain `highwayhash` does not exist) | `pip install highwayhash-cffi` -> rc=0 |
| `pf_highway.py` is correct | 110 lengths 0..293,593 vs the reference C, 0 mismatches |

## 2. What is NOT done

- **`dest` and the y source.** Words can be *replaced in place*, not composed.
  This is the only thing between us and writing programs.
- Multi-instruction programs from scratch. SHA-256 still uses the compiler's
  register allocation.
- **The SHA-256 splice test has never been run.** The pipeline is written and
  verified offline (byte-identical), but no TPU has executed it yet.

## 3. Run this first (the SHA-256 splice test)

```bash
cd /content/anubis-solver && git pull
cd src/google/tpu && make sha256_pjrt

LIB=/usr/local/lib/python3.13/dist-packages/libtpu/libtpu.so
./sha256_pjrt --lib $LIB --serialize /tmp/sha.bin --bench-hashes 1

python3 isa/gen_sha256_kernel.py /tmp/sha.bin \
        --out asm/sha256_kernel.s --verify --splice /tmp/sha_patched.bin

./sha256_pjrt --lib $LIB --load /tmp/sha_patched.bin --bench-hashes 1000000
```

What it means:

- `gen_sha256_kernel.py` writes every record of the compiled kernel as one line
  of assembly (ALU records as `op=.. f3=.. imm=.. immraw=.. bits=..`, everything
  else as `.raw`), then runs **pfasm** over it and splices the result back.
- `--verify` requires the re-assembled body to be byte-identical to the
  compiler's. Offline this already passes on a 544-record body (71 ALU + 473
  `.raw`).
- The last command makes the **TPU execute bytes our assembler produced**. If
  the MHash/s is normal and a nonce verifies, the ASM is running on the device.
  Success is digest equality / a verified nonce, not a pretty number.

If it fails, the useful data is: the `--verify` line (byte mismatch?) and the
`--load` error.

## 4. Then: finish the operand map (this unlocks real programs)

`probe.py --quick --kernel` runs 18 one-bit probes. Current status: **both
positive controls pass** (byte 53 bit 6 and byte 54 bit 1 change the answer), so
the harness works; every byte 33..37 probe reads `no effect` or `TIMEOUT`.

Why: the probe kernel is `(iota + n) + K`, so one broadcast value sits in every
register. Swapping the x nibble selects an equally-valued register, and writing
a different destination keeps the same value. The fields may be perfectly
correct and still be invisible.

**Next step is a kernel with distinct values in different registers**, e.g.
`(iota * 7) + (iota + K)`, then rerun the probe:

1. add `alu2.mlir.tmpl` next to `alu.mlir.tmpl`,
2. point `probe.py --kernel` at it,
3. probe the record that differs between K and K+1 (the code already finds it).

Expected: `34.4`/`34.7` (x nibble) become `CHANGED`, and one of `36.0/36.1/36.4`
or `35.x` becomes `CHANGED` — that is `dest` or `y`. Once known, `pfasm` can
allocate registers and `asm/sha256_pf.s` (the 2,788-line skeleton, 778 shifts
encoded, 1,764 pending) becomes executable.

## 5. Expensive lessons — do not repeat

1. **The HashX donor returns a per-lane boolean** (all zeroes), so it cannot
   show an instruction change. Any semantic test needs a kernel whose output is
   the arithmetic: `isa/alu.mlir.tmpl`.
2. **Probe a live record.** The first ALU record in a body is usually setup
   machinery. The code now diffs K and K+1 compiles and probes a record that
   really changes the answer.
3. **Every device run needs a timeout.** A bad field value hangs the kernel; one
   probe blocked a sweep for 13 minutes.
4. **`imm << 6` loses the low six bits.** Real records have them set (`0x43`,
   not `0x40`); `pfasm` needs `immraw=0xNNNN` to round-trip a real body.
5. **A record is its own template.** `.template <hex>` before the instruction is
   what makes the listing byte-exact; without it pfasm copies its built-in
   template's bytes 0..33.
6. Do not write another 2,000-line file that cannot run. The user said so.

## 6. File map

| path | what |
|---|---|
| `isa/pfasm.c`, `pfasm.h` | the assembler: `--asm`, `--disasm`, `--opcodes`, `--selftest`, `--program/--at`, `--template-hex`; directives `.template`, `.raw`; keys `op= imm= immraw= f3= x= bits=` |
| `isa/pf_opcodes.json`, `pf_opcodes_gen.h` | 386-op table + generated C |
| `isa/pf_highway.py` | validated pure-Python HighwayHash64 |
| `isa/pf_patch.py`, `pf_riegeli.py` | Riegeli container rewrite |
| `isa/probe.py` | operand probe (`--quick --kernel`), records results to `probe_results.json` |
| `isa/asmtest.py` | end-to-end assembler test (T1 fidelity, T2 differential, T3 naming) |
| `isa/alu.mlir.tmpl` | the small kernel the tests compile (K=13/K=14) |
| `isa/gen_sha256_kernel.py` | compiled SHA-256 -> `asm/sha256_kernel.s` -> splice |
| `asm/sha256_pf.s` | SHA-256 skeleton listing (shifts only until dest/y land) |
| `asm/gen_sha256_pf.py` | generates the above |
| `src/google/tpu/sha256_pjrt.c` | now has `--serialize` / `--load` |

## 7. Status of the original goal

**HashX on the TPU in VPU assembly: not achieved.** The StableHLO HashX tier
works (~249 MHash/s) and is a different path. What is achieved is the toolchain
that goal needed: a verified opcode table, an assembler whose output the device
obeys, and a container rewrite that libtpu accepts. The single missing piece is
the operand map (`dest`, `y`), and section 4 is the shortest route to it.
