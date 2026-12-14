# `src/dna/` — SHA-256 as a DNA strand-displacement circuit

This is the DNA tier. A real SHA-256 over the 68-byte Anubis message is lowered
to a Boolean circuit, then to **seesaw DNA threshold gates**: every wire is a
unique 20-nt DNA domain, every bit is a dual-rail pair of signal strands, and a
gate releases its output strand when enough input strands are present. `simdna`
runs the resulting reaction circuit in silico and can search Anubis nonces.

DNA computing is massively parallel: a test tube holds copies of every
candidate molecule at once. The simulator honours that shape by carrying 64
independent test tubes — 64 candidate nonces — through the circuit in one
64-bit word per wire. It is not a wet-lab claim and no strand was synthesised;
it is a concrete gate-level DNA circuit plus an executable model of its ideal
threshold semantics.

```
68-byte message (randomData || nonce)
        │
        ▼
  dual-rail Boolean circuit  (SHA-256, two blocks)
        │  AND / OR / majority gates
        ▼
  661,996 DNA threshold gates over 663,086 unique 20-nt domains
        │  ideal seesaw semantics, 64 lanes per simulation
        ▼
  32-byte digest  →  Anubis leading-zero-bit check
```

## Build and test

```bash
make                    # simdna + sha256.dna (~11 MB, generated)
make check              # DNA invariants, hashlib KATs, whole Anubis searches
make strand N=1090      # one wire's DNA domain and its complement
make clean
```

`make` regenerates the circuit in about 2 seconds. `simdna` is plain C99,
no dependencies.

```bash
printf '%068d' 0 | ./simdna hash sha256.dna
./simdna anubis sha256.dna --data <128 hex digits of randomData> \
         --difficulty 16 --quiet
```

`simdna anubis` prints the winning `nonce` and digest hex. It picks the nonce
byte order the same way Anubis does: little-endian when `randomData[63] >= 0x80`,
big-endian otherwise; it stops with status 1 when `--count` nonces are
exhausted. `make check` verifies both byte orders and compares the winnings
against an independent `hashlib` search.

## What is in the tube

| file | what |
|---|---|
| `gen_dna.py` | SHA-256 → dual-rail AND/OR/majority netlist → `sha256.dna`, plus the domain-sequence function |
| `simdna.c` | circuit loader and 64-lane bit-sliced simulator, `hash` and `anubis` commands |
| `check.py` | domain invariants, five digest KATs, three live Anubis searches, exhausted-range check |
| `Makefile` | `all`, `check`, `strand`, `clean` |

### The DNA encoding

Every wire has one 20-nt domain. The sequence is `AC` followed by nine 2-nt
codons from an 8-symbol alphabet whose first base is always A or C:

```
wire 1    5'-ACACACACACACACACACCA-3'
          3'-TGGTGTGTGTGTGTGTGTGT-5'
wire 1090 5'-ACACACACACACAGCAACAG-3'
          3'-CTGTTGCTGTGTGTGTGTGT-5'
```

The construction guarantees three things. All domains start with `AC`, so the
reverse complement ends with `GT`; no domain contains `GT`; and no reverse
complement can therefore be a domain (or its own). The nine 3-bit codons make
every wire id unique. These are abstract Watson-Crick domains, not
thermodynamically screened oligos — a real tube would need an orthogonality
check such as NUPACK before synthesis.

A bit is **dual rail**: true and false are two distinct signal strands, and
exactly one is present. That removes the need for a NOT gate (just address the
other rail). Logic gates are threshold gates:

| gate | threshold | meaning |
|---|---:|---|
| AND(a,b) T / F | 2 / 1 | T = aT·bT; F = aF OR bF |
| OR(a,b) T / F | 1 / 2 | T = aT OR bT; F = aF·bF |
| XOR(a,b) T / F | 1,2,1 / ... | two AND terms followed by OR, per rail |
| MAJ(a,b,c) T / F | 2 / 2 | at least two T (resp. F) strands |
| Ch(e,f,g) T / F | 2,2,1 / ... | (e·f) OR (~e·g), per rail |

Rotations are free: `ROTR` just reads a different wire in the word. SHA-256 is
built from 64 rounds of Σ/Ch/Maj/32-bit adders plus the message schedule, and
constant wires collapse gates at generation time. The full two-block message
(`randomData` 64 bytes, then `nonce || 0x80 || zeros || 0x220_00000000000000`)
is 661,996 gates / 663,086 wires.

### The simulator and its speed

`simdna` evaluates each gate as a 64-bit word operation (one bit per test
tube). A gate's threshold semantics is exhaustive over 1–3 inputs, so a batch
of 64 nonces costs 661,996 simple bitwise operations. On this machine a
difficulty-16 search averages 106,689 nonces in about **6 seconds** (~17 kH/s),
and a single `simdna hash` process takes about **22 ms** including loading the
11 MB netlist. A difficulty-12 search is a fraction of a second. That is slow
next to SHA-NI, and the point is not the number: it is that every hash is a
molecule's journey through a DNA gate network, not a `sha256()` call.

## Limits

- The simulator uses ideal digital threshold semantics: no leaks, no
  strand-displacement kinetics, no concentrations, no toehold binding rates,
  and unlimited copies for fan-out. It does not claim a wet-lab yield.
- Domains are structurally unique and non-reverse-complement, but are not
  folded or screened for secondary structure; real synthesis needs a sequence
  design pass.
- Only the `sha256` tier and the fixed 68-byte Anubis message.
- 64 nonces per simulation batch is the machine word, not a physical limit;
  a tube could hold vastly more molecules in parallel.
