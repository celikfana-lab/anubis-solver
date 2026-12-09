# Anubis on a PlayStation 2

A `sha256` solver for the PS2's Emotion Engine: a 294.912 MHz MIPS R5900 with
32 MB of RAM and no SHA extension. The UI is a 640x448 version of the PS1
port's screen - coloured keypad, seven-segment difficulty digits, live rate
and a progress bar. You type the challenge with the pad, it scans nonces, and
it prints the nonce and the `response` you paste back into the Anubis page.

```
Anubis page  --(64 hex digits, by hand)-->  PS2  --(nonce + response)-->  Anubis page
```

The pad is the input device, so the interface is the point: sixteen buttons,
sixteen hex digits, one press each, nothing to memorise. The Build output is a
plain PS2 ELF named `anubis-solver.elf`, which ps2link, OPL, wLaunchELF or
PCSX2 can launch directly.

## Build

The only dependency is [ps2sdk](https://github.com/ps2dev/ps2sdk) and the EE
toolchain (`mips64r5900el-ps2-elf-gcc`). On a machine with the standard
`/usr/local/ps2dev` install:

```bash
export PS2DEV=/usr/local/ps2dev
export PS2SDK=$PS2DEV/ps2sdk
export PATH=$PS2DEV/bin:$PS2DEV/ee/bin:$PS2DEV/iop/bin:$PS2DEV/dvp/bin:$PATH

make                 # -> anubis-solver.elf (four-lane MMI, scalar fallback)
make hosttest        # the scalar SHA-256 KATs on your PC
make hosttest-mmi    # the MMI wrapper + the generated assembly in a model
make mmi             # the same image under an explicit name
make demo            # auto-solves a fixed vector and prints PASS/FAIL
make clean
```

Or point the build at an install without exporting anything:

```bash
make PS2DEV=/usr/local/ps2dev
```

`make` links against the SDK's `Makefile.pref`/`Makefile.eeglobal`, so the
usual ps2sdk sample layout applies. The ELF is self-contained; the IOP
modules it needs (`SIO2MAN`, `PADMAN`) are loaded from `rom0:` at startup.

`make` builds the four-lane MMI kernel. It self-tests itself against the scalar
core at boot and falls back to scalar C if the console disagrees; `make scalar`
builds the scalar-only image.

## Speed

Measured on a PAL console (50 Hz) and in PCSX2 2.9 with the EE recompiler:

| | |
|---|---:|
| real console | **136,500 hashes/s** |
| PCSX2 | 60,600 hashes/s |
| cycles per digest | ~2,160 |
| difficulty 26 (2^26 expected) | 8m11s real, 18m27s emulated |

The emulator is *slower* than the hardware here, so a PCSX2 screenshot is a
floor. The numbers, and why they are what they are, are in
[`SPEED.md`](../../../SPEED.md#sha-256-on-a-playstation-2-the-same-slow-end-one-generation-later).

## Launching it

* **ps2link** - boot the console with ps2link, then from the host:

  ```bash
  ps2client execee host:anubis-solver.elf
  # or
  make run
  ```

* **wLaunchELF / OPL** - copy `anubis-solver.elf` to a USB drive or the
  memory card and run it from the file browser / Apps menu.

* **PCSX2** - `System -> Boot ELF...`, or from a shell:

  ```bash
  pcsx2 -batch -elf anubis-solver.elf
  ```

  It is a normal EE ELF, so no disc image is involved.

## Built-in test vector

On the challenge screen, **Cross+Circle** fills in

```
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

and jumps to the difficulty screen. The result screen then checks the solve
against a hardcoded table of the first nonce and digest for **every difficulty
1..32**, printing `KNOWN ANSWER: PASS` or `FAIL` (plus the engine that ran it).
Tiers can share an answer: a nonce with more leading zeros also satisfies the
tiers below it, and the table records the first nonce for each tier.

Some answers:

| difficulty | nonce | response |
|---|---|---|
| 1 | 1 | `45468928bc0d62a4ad4edf1e001b792f263359455a18d8ccdea88ed390bb759f` |
| 8 | 802 | `0075a2713d1f712b20912ecc86e0aee3e7b4701fc95b4d2acb9df733c649816c` |
| 12 | 1206 | `00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee` |
| 16 | 88446 | `000081e2b0b9706220737407c47baa30470ac4f670ae1b8a9c5a464e4e01bb68` |
| 20 | 91880 | `0000035e8dc8ade2fcb30232d8d7c18eeed996f5a3c1c132eb5589449ca8e738` |
| 24 | 26992369 | `0000001395051a12f6598d8f8bf6ef73bc91a0ffce1ad8a3ce5b83d78de4c4e0` |
| 28 | 103494139 | `000000059bc92597c96568cf4b2119e413cb36bb69c2921addfd84bc780a2835` |
| 32 | 966232523 | `0000000002fff3c25e1f08d7e56d965f9aad32353d96004d7adaf0326d86cde2` |

## Demo image

Typing 64 hex digits with a pad is a bad way to smoke-test the console, so
`make demo` builds `anubis-solver-test.elf`. It boots straight into a solve of

```
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

with difficulty 12 and little-endian nonces (the last byte is `ef`). The
answer is nonce `1206` and response

```
00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee
```

and the result screen prints `DEMO VECTOR: PASS` when both match, plus which
engine solved it. No pad input is needed, and it still runs the scalar
self-test first (plus the MMI self-test in an `MMI=1` build).

## Controls

Fifteen seconds of muscle memory, then you stop reading this table:

| digit | button | digit | button |
|---|---|---|---|
| 0 | Cross (X) | 8 | D-pad up |
| 1 | Circle (O) | 9 | D-pad right |
| 2 | Triangle | A | D-pad down |
| 3 | Square | B | D-pad left |
| 4 | L2 | C | Select |
| 5 | L1 | D | Start |
| 6 | R1 | E | L3 |
| 7 | R2 | F | R3 |

Digits are committed when you **release** the button; that is what makes the
two-button chords reliable even when the second shoulder arrives a frame late.

| action | input |
|---|---|
| load the built-in test vector | X+O (Cross+Circle) on the challenge screen |
| delete | L1+R1 (hold to repeat), or one full turn of the right stick |
| move the caret | left stick |
| accept the challenge / start solving | L2+R2 (or Cross on the difficulty screen) |
| change difficulty | D-pad up / down (hold to repeat) |
| stop solving | Cross |
| new challenge from the result screen | Start |
| back to difficulty | Select |

The challenge is 64 hex digits (32 bytes) in the normal Anubis case. The
solver also accepts any even number of hex digits up to 64, and picks the
nonce byte order from the last challenge byte, exactly like Anubis does
(`>= 0x80` means little-endian).

## How it works

An Anubis `sha256` message is `raw_challenge || uint32_nonce`. With a 32-byte
challenge that is 36 bytes, so the whole hash is one 64-byte SHA-256 block:
the padding and the bit length never change during a search. `sha256_ps2.c`
builds that block once and the hot loop only patches the nonce word before
running the 64 rounds - no second compression, no 64-bit length arithmetic.

The default build is the scalar C core. There is also a four-lane MMI kernel
that packs four consecutive nonces into the Emotion Engine's 128-bit registers,
in `sha256_mmi.S` (generated by `tools/gen_ps2_sha256_mmi.py`): `paddw`
supplies the mod-2^32 adds and `psllw`/`psrlw` + `por` the rotates, under 7 KB
of straight-line MMI. It passes the Python model with 128-bit/four-lane
registers on the host (`make hosttest-mmi`), and it passes its self-test on the
console. If a console ever disagrees the solver falls back to scalar C and says
so on screen.

The scalar core is the reference. Every hit is re-checked with
`ps2_sha_digest_ok()` before it is reported, and the MMI build also runs both
engines over the same deterministic challenges at boot and falls back to scalar
C if anything differs.

The screen is a PS1-style 2D UI on the GS: `libdraw` filled rectangles for the
header, the 4x4 keypad, the seven-segment difficulty digits and the progress
bars, and the libdebug 8x8 font drawn as 2x2 rectangles for text. The PS1
port's 320x240 layout is used unchanged with every coordinate doubled, so it
has the same look at 640x448. `ui.c` double buffers the framebuffer and only
redraws when the screen changes; during a solve it refreshes twice a second,
while the hash loop runs in chunks of 32768 nonces and polls the pad between
chunks.

`make hosttest` compiles the same SHA-256 core with the host compiler and runs
the known-answer vectors, the response formatter, and a scan at every
difficulty from 1 to 20. If that passes, the console's maths is the same code.

## Files

| file | contents |
|---|---|
| `sha256_ps2.c/.h` | one-block scalar SHA-256, its scan loop and the self-test |
| `sha256_ps2_rounds.h`, `sha256_ps2_vectors.h` | generated round macros and known answers |
| `sha256_ps2_mmi.c/.h` | four-lane MMI scan, masks, lane extraction and MMI self-test |
| `sha256_mmi.S` | generated four-lane compression (MMI, 3x the 16-round block) |
| `test_host_mmi.c` | host wrapper test with the scalar compression standing in |
| `main.c` | entry / difficulty / solving / result states, pad-driven UI |
| `ui.c/.h` | PS1-style 640x448 libdraw UI: boxes, keypad, big digits, bars |
| `pad.c/.h` | libpad wrapper: edges, both ports, DualShock sticks |
| `fmt.c/.h` | small integer formatters (no unreliable 64-bit printf) |
| `test_host.c` | host-side KATs and scan checks |
| `Makefile` | ps2sdk ELF build, `hosttest`, `run` |

Part of anubis-solver; MIT, see `../../../LICENSE`.
