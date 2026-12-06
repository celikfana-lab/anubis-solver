# `src/malbolge/` — SHA-256 in the Malbolge20 source language

This is the Malbolge tier. It contains a real SHA-256 implementation written
in the **C subset that the Malbolge20 toolchain accepts**, a generator for it,
and a fast x86-64 engine for Malbolge20 programs. It is not a runnable Anubis
tier: the SHA-256 source translates to a Malbolge20 program too large for the
machine's address space, and that is measured below rather than hand-waved.

Piret stays in `../../old/`.

## What is here

| file | what |
|---|---|
| `sha256.c` | SHA-256 over stdin, lowercase hex on stdout, written in the Malbolge20 C subset |
| `gen_sha256.py` | regenerates `sha256.c` (round constants, IV, little-endian byte order) |
| `native_eof.h` | native-build shim: Malbolge20's INPUT reports EOF as 59049, C's `getchar()` as -1 |
| `fast20.c` | x86-64 engine for Malbolge20 images (table-driven crazy op, mmap, lazy blocks) |
| `Makefile` | `make check`, `make bench`, `make sha256.mg/.mc` |

The C subset is tiny: `int`, arrays, functions, `while`/`if`, `+ -`, comparisons,
`getchar()`/`putchar()`. There are no bitwise operators, no `* / %`, and no
32-bit type; integers live in the 20-trit ring `0..3^20-1`. `sha256.c` therefore
represents a word as four little-endian byte limbs, implements AND/XOR/OR by
MSB-first bit loops (`DIV2[]`/`BIT0[]` tables), and does add-with-carry one byte
at a time. `gen_sha256.py` emits the constants because the C subset rejects hex
literals and negative numbers.

## It is a correct SHA-256

```
$ make check
sha256(''): ok
sha256('abc'): ok
sha256(56 bytes): ok
```

Also checked against `sha256sum` for lengths 0..1023, including the padding
boundaries (55/56/57, 63/64/65, 119/120, 999/1000).

## Why there is no runnable `.mb` in this directory

The toolchain is `pyMalbolge` (pure Python) or the upstream
[`malbolge20_creator`](https://gitlab.com/malbolge20/malbolge20_creator)
(C++/Python). Both were measured. The upstream one is the fast one: its C++
`init` assembles a 2.0 GB image from a 10.1 MB `.data` in about 62 s
(`report/20261006_init高速化.md`), so assembly throughput is not the wall.

The wall is the **address space**. Malbolge20 has `3^20 = 3,486,784,401`
cells. The `.data` layout produced from this source reports an entry address:

| toolchain / source variant | entry address | fits? |
|---|---:|---|
| pyMalbolge C path, generic stdin | 4,569,358,498 | no |
| upstream highlevel, generic stdin | 3,977,025,505 | no |
| fixed 68-byte input, raw output | 3,760,748,332 | no |
| + removed the unused `mul()` helper | **3,734,634,873** | no (6.6 % over) |

The upstream C++ `init` stops with `memory error` when `code_size / 59049`
would need block 59,049 or higher; that is exactly the address-space limit, not
an allocation failure (4.5 MB RSS at exit). A C or multithreaded rewrite of the
assembler cannot change it: the best layout needs 247,850,472 more addresses
than Malbolge20 has (6.6 %).

Tried and rejected as size reductions: splitting the schedule and round loops
(+9.4 M addresses), rotating the working-variable offsets instead of copying
(+8.0 M), inlining `copy4` (+36.2 M). Removing the unused `mul()` was the only
win (-26.1 M). Getting the remaining 6.6 % needs compiler-level peepholes or a
different limb representation; source edits at this level do not reach it.

The source here now hashes exactly **68 bytes** (the Anubis `randomData ||
nonce` message) and emits the 32 digest bytes, which is the smallest variant
found. To go further one needs a smaller code generator (compiler-level
peepholes), a different SHA-256 representation, or a >20-trit variant. All
three are language/compiler work, not assembler work.

## The 22-trit attempt (not delivered)

A 22-trit port was tried on the 56-core server: `3^22` limits, 11 base-9
digits in `op`, `rot` by `3^21`, `CONST_1/2/PAT`, 531,441 blocks and a
matching uint64 interpreter were patched into the highlevel, ternary, lowass
and parse_mc2 stages. `examples/hello.c` and a one-character program assemble
(1.04 MB and 289 KB `.mb`), but both hang or crash before printing. The
generated `OPR`/`ROT` sequences and the assembler's `op_rev`/`var_generate`
identities are derived for 10 base-9 digits; changing constants and loop
counts does not re-derive them for 11. A correct 22-trit backend is a
code-generation rewrite, not a width patch.

## `fast20` — the fast engine (not a tracing JIT)

`fast20` keeps the reference memory model but removes the slow parts:

- the crazy op is ten base-9 table lookups instead of ten `pow()` calls,
- the source is `mmap()`ed, not read with `getc()`,
- blocks are allocated on first touch,
- C and D are single 20-trit integers; increment is an add,
- `C % 94` is carried incrementally, so the decode has no division.

`./bench.py` runs the reference and `fast20` on the same image, checks their
stdout is byte-identical, and reports the median of several runs:

| program | size | instructions | reference | fast20 | speedup | reference M/s | fast20 M/s |
|---|---:|---:|---:|---:|---:|---:|---:|
| `hello20.mb` | 188 KB | 46,417 | 54.7 ms | 10.6 ms | 5.16x | 0.85 | 4.4 |
| `loop100.mb` | 14.9 MB | 16,621,729 | 2324.8 ms | 127.7 ms | **18.20x** | 7.15 | 130.1 |
| `tiny.mb` | 39.3 MB | 14,326,463 | 1816.3 ms | 133.5 ms | 13.60x | 7.89 | 107.3 |

`sha256.c` hashes one 68-byte Anubis message per process (one hash) and emits
32 raw bytes; the native build is a correctness reference, not a speed one.
Run-to-run variance on this laptop is roughly ±10 %.

A tracing JIT is the obvious next step and is *not* what this is. Malbolge
rewrites the cell it just executed and its jumps read a data cell, so a trace
must be guarded per cell; a naive native block is wrong the second time the
cell's value has rotated. The design for a guarded trace (compile a run of
(addr, cell value) pairs, chain on a value compare, fall back on mismatch) is
recorded here rather than claimed as done.

## Build and run

```sh
make                      # sha256 + fast20
make check                # known-answer tests
make bench                # hello20: reference vs fast20
./bench.py                # all three images; needs pyMalbolge in MALBOLGE_DIR
./fast20 --stats prog.mb  # any Malbolge20 image
git clone https://github.com/Aiaid/pyMalbolge
make MALBOLGE_DIR=$PWD/pyMalbolge sha256.mc   # 19.5 MB of LAL
```

## Status

- SHA-256 in the Malbolge20 C subset: **done and verified natively**.
- Malbolge20 image of it: **does not fit the address space** — best layout entry 3,734,634,873 vs the 3,486,784,401 limit (6.6% over); rejected by the upstream C++ `init`.
- Fast x86-64 engine: **done** (5–18× the reference; 107–132 M instructions/s on the two large images).
- Tracing JIT: **design only**; the self-modifying cell makes it a guarded-trace
  problem, not a static-translation one.
