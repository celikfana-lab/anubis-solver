# `src/brainfuck/` — SHA-256 in Brainfuck, for the Anubis `sha256` tier

This is the Brainfuck tier: a real SHA-256 written as a generated Brainfuck
program, and a small engine (`fastbf`) that runs it fast enough to hash an
Anubis message. It hashes the 68-byte message the `sha256` tier uses
(`randomData` 64 bytes || the 4-byte nonce), produces the 32 raw digest bytes,
and the engine can search nonces and check the leading-zero-bit rule itself.

It is genuinely a Brainfuck program: `sha256.b` contains only `+ - < > [ ] . ,`
and is run by a normal 8-bit-cell Brainfuck interpreter. It is not a practical
solver — one hash is about 38 ms here — but it is correct, and unlike the
Malbolge tier in [`../malbolge/`](../malbolge) there is no size wall: it runs.

```
$ make
python3 gen_sha256.py sha256.b
sha256.b: 306866400 bytes, tape 1412 cells
cc -O2 -Wall -Wextra -o fastbf fastbf.c

$ head -c 68 /dev/zero | ./fastbf sha256.b | xxd -p -c 256
1751ac12e70e15b4f76c16775cd329ae55973b612521dab2de828a5cdb6c8ab3
```

## What is here

| file | what |
|---|---|
| `gen_sha256.py` | the generator: a tiny BF macro assembler plus the SHA-256 schedule, padding and rounds |
| `sha256.b` | the generated program (not checked in; `make` writes it) |
| `fastbf.c` | the engine: run-length tokeniser, jump table, 8-bit cells, 2 MiB tape, `--anubis` search |
| `check.py` | five digests against `hashlib`, plus three whole Anubis searches (both nonce byte orders) |
| `bench.py` | one-hash timing |
| `Makefile` | `all`, `check`, `bench`, `clean` |

## How the SHA-256 is represented

A 32-bit word is **32 consecutive cells, one bit per cell, LSB first**. That is
the whole trick:

* **Rotations are free.** `ROTR6(e)` just reads `e[(i+6)%32]`; no data moves.
* **XOR is arithmetic.** Three bits are added into a cell (`0..3`) and reduced
  modulo two; the generator's `xor_bits` does that with a short `if >= 2:
  subtract 2` test.
* **There is no NOT.** `~e & g` is rewritten as `g ^ (e & g)`, so every bit in
  the program is a sum reduced modulo two or an AND written as "if b: add a".
* **Addition is a ripple of full adders.** `add_words` moves the destination
  bit, source bit and carry into one cell (`0..3`); `reduce2` splits it back
  into sum and carry. `H' = H + working` feed-forward is applied at the end of
  each block.
* **The state rotates instead of being copied.** New `a`/`e` are written into
  the old `h`/`d` slots and the name→slot table shifts by one each round, so
  the round's 7 word copies disappear.
* **W is a 16-word ring.** `W[t]` overwrites `W[t-16]` in the ring, which is
  exactly the word that is dead after that schedule step.

Layout: state slots 0..255, ALU/flag cells 256..271, eight word temporaries
320..575, the W ring 576..1087, the 68 input bytes, then the 8 feed-forward
save words. `sha256.b` touches 1412 cells; `fastbf` sizes its tape at 2 MiB.

The message is read with 68 `,` instructions. A byte is split into bits by
repeated halving (each unit: decrement, swap a one-hot parity pair, bump the
quotient), then written into the big-endian word position. Padding is emitted
as constants: `0x80` at byte 68, and `68*8 = 0x220` in the last 8 bytes of the
second block. Output is the eight state words serialised big-endian, one `.`
per digest byte.

## The engine

`fastbf` compiles the text once into tokens: runs of `+ - > <` become one token
with a count, and `[`/`]` carry precomputed jump targets. Cells are `uint8_t`
so the program relies on ordinary 8-bit wrapping; the tape is 2 MiB, allocated
once and `memset` between runs.

```
fastbf [--stats] [--repeat N] sha256.b          # stdin 68 bytes -> stdout 32 bytes
fastbf --anubis <64-byte hex> --difficulty BITS [--start N] [--count N] \
       [--stats] [--quiet] sha256.b
```

`--anubis` builds `randomData || uint32 nonce` exactly the way Anubis's wasm
oracle does (`sha256OracleHash`): the nonce is little-endian if
`randomData[63] >= 0x80`, big-endian otherwise. A digest is valid when it
starts with `difficulty` zero bits (not hex digits — the `sha256` tier counts
bits). It prints `nonce N` and the digest hex on success and exits 1 when the
range is exhausted.

On this machine (a laptop-class x86-64, `-O2`):

| measurement | value |
|---|---:|
| generated program | 306.9 MB, 9,037,331 tokens |
| one 68-byte hash | 30–38 ms |
| engine throughput | ~9.0M tokens per hash, 5–7 G run-length ops/s |

A difficulty-16 challenge averages 65,536 hashes, so about **35–40 minutes** — this
is the "it runs, and it is really Brainfuck" tier, not one to reach for. Small
demonstration challenges (difficulty ≤ 8) are seconds.

## Build and test

```bash
make                 # sha256.b + fastbf
make check           # hashlib KATs and three live Anubis searches
make bench           # 20 hashes through the engine
```

`make check` runs the engine against `hashlib.sha256` on five 68-byte messages,
then asks it to solve real Anubis-style challenges for difficulties 4 and 6 in
both nonce byte orders and compares the nonce and digest with an independent
`hashlib` search. `sha256.b` is generated on demand and is not committed.

## Limits

* Exactly 68 input bytes; the padding and block count are baked in, which is
  what Anubis's `sha256` tier issues.
* 8-bit wrapping cells and `,` returning 0 at EOF, i.e. ordinary Brainfuck.
* The generated program is huge (307 MB) because the program is fully unrolled
  over rounds, words and bits. It is regenerated in about 4 seconds and is
  gitignored. A loop-based generator would be far smaller and far slower.
* Only the `sha256` tier; `fast`, `argon2id`, `hashx` and the others live in
  the C core. This directory does not link into `libanubis_solver.so`.

MIT, like the rest of the original code here.
