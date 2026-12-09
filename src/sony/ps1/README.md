# Anubis on a PlayStation 1

A `sha256` solver that runs on a 33.87 MHz MIPS R3000A with 2 MB of RAM, on a
console that has no keyboard and no network stack. You type the challenge with
the pad, it scans nonces, and it prints the nonce and the `response` you paste
back into the Anubis page.

```
Anubis page  --(64 hex digits, by hand)-->  PS1  --(nonce + response)-->  Anubis page
```

The pad is the input device, so the interface is the point: sixteen buttons,
sixteen hex digits, one press each, nothing to memorise.

![A PlayStation 1 running the solver](../../docs/img/ps1/ps1-console.webp)

![The solving screen on a television](../../docs/img/ps1/ps1-solving.webp)

## Build

```bash
make                 # -> build/ps1-anubis.exe (PS-EXE, about 47 KB) + .bin/.cue
make exe             # just the PS-EXE
make iso             # just the bootable CD image
make hosttest        # the SHA-256 KATs on your PC, no SDK or console needed
make clean
```

The default SDK path is `../../../../../chobore/toolchain/PSn00bSDK-0.24-Linux`
(this checkout sits beside a PSn00bSDK tree); override it:

```bash
make SDK=/path/to/PSn00bSDK
```

`make iso` needs `mkpsxiso` from the SDK. The PS-EXE runs as-is from a memory
card manager, a flash cart or `-batch` in an emulator; the cue is for burning
or mounting.

Emulator smoke test (DuckStation, software renderer, no GUI prompts worth
reading):

```bash
DuckStation -batch build/ps1-anubis.exe
```

## Getting a BIOS

The solver itself does not use the BIOS - the disc boots straight into our own
code - but DuckStation and other emulators ask for a BIOS image before they will
start. If you want to obtain one without downloading a dump, use
[gage-marshall/psx-bios-decomp](https://github.com/gage-marshall/psx-bios-decomp)
by [@gage-marshall](https://github.com/gage-marshall): a matching decompilation
of the PS1 BIOS, one source tree that builds all 25 known images byte for byte
with Sony's own MIPS 2.11 compiler. No ROM is needed to build; each image is
verified against its SHA1.

```bash
git clone --recursive https://github.com/gage-marshall/psx-bios-decomp
cd psx-bios-decomp
python3 -m venv .venv && .venv/bin/pip install pyyaml rabbitizer
./configure.py            # default: scph5501 (v3.0 USA)
ninja                     # -> build/scph5501.bin: OK
```

`./configure.py --bios <target>` picks another image, and `tools/buildall.sh`
builds every one. Take the `.bin` that DuckStation wants and leave this repo's
build alone.

A caveat worth stating plainly: the result is still Sony's copyrighted BIOS,
reconstructed from source, and whether you may build and use it varies by
jurisdiction. The decompilation is a way to get an image you can inspect and
rebuild, not a licence from Sony, so make your own call and do not read this
section as legal advice. It is also unnecessary for this build - `make` produces
a self-contained disc, and `DuckStation -batch` runs the bare PS-EXE.

## When a pad does not come up

A PlayStation pad answers as **DIGITAL** until it is asked for analog mode, and a
hot-plugged pad usually misses the first ask. So the port keeps asking, forever:

- any reply as `DIGITAL` triggers `CONFIG_MODE(1)` + `READ` again every 0.4 s, and
  every 4 s once a pad has ignored six asks (a digital-only pad then just works,
  with the stick hints hidden);
- a pad that answers as `CONFIG_MODE` gets asked to leave config mode every 0.5 s,
  which is what rescues a handshake that was interrupted or a pad that was plugged
  in while already in config mode;
- a reply older than a quarter second counts as "no pad", so unplugging a
  controller actually removes it from the screen.

The entry screen shows the state instead of guessing: `DIGITAL`/`ANALOG` with the
poll rate and port when the pad is usable, `PAD FOUND - ASKING FOR ANALOG MODE`
while the handshake runs, and `NO CONTROLLER - PORT 1 OR 2` only when nothing is
answering on either port.

## Burning a disc

`make` leaves two images in `build/`:

| file | what it is | burn it with |
|---|---|---|
| `ps1-anubis.bin` + `ps1-anubis.cue` | the real thing: one MODE2/2352 track with XA attributes, like a pressed PS1 disc | `cdrdao` (below), or K3b's "burn CD image" with the `.cue` |
| `ps1-anubis.iso` | the same files as plain ISO9660 (2048-byte sectors), made with `bchunk`; the console boots this too, it just is not the layout a PS1 disc normally has | any ISO burner: `xorriso`, K3b, Brasero, `dd` to a USB stick |

```bash
# the faithful disc (needs cdrdao, Debian: apt install cdrdao)
cd build && sudo cdrdao write --device /dev/sr0 --speed 16 ps1-anubis.cue

# the plain ISO with what a stock Kubuntu has
cd build && xorriso -as cdrecord -v -data speed=16 dev=/dev/sr0 ps1-anubis.iso
```

Use a **CD-R** (CD-RW works on most consoles but some PS1 drives are fussy), and
burn slowly - 8x to 16x - because the drive in a 1995 console is not good at
reading a modern burner's 48x pit geometry. `xorriso` here is libburnia's
cdrecord emulation, so if it is missing install `cdrdao` or use the desktop
burner instead.

No disc needed to run the solver: DuckStation loads `ps1-anubis.cue` directly,
or `DuckStation -batch build/ps1-anubis.exe` for just the executable.

## Controls

The mapping is the whole point, so it is on screen too.

| digit | button | digit | button |
|---|---|---|---|
| 0 | Cross | 8 | D-pad Up |
| 1 | Circle | 9 | D-pad Right |
| 2 | Triangle | A | D-pad Down |
| 3 | Square | B | D-pad Left |
| 4 | L2 | C | Select |
| 5 | L1 | D | Start |
| 6 | R1 | E | L3 |
| 7 | R2 | F | R3 |

Digits are grouped by physical cluster and counted upwards: the four face
buttons are 0-3, the four shoulders are 4-7, the d-pad is 8-B, and the four
middle buttons are C-F. Counting a cluster beats memorising sixteen arbitrary
assignments.

Two chords, both of which use buttons that are also digits:

| input | meaning |
|---|---|
| **L1 + R1** | delete the digit left of the caret; **hold it** and it repeats like backspace |
| **L2 + R2** | next: parse the challenge and go to the difficulty screen |
| **right stick, one full turn** | delete (backspace), no button spent |
| **left stick left/right** | move the caret; hold to scroll. Digits are inserted at the caret |

Digits commit on **release**, not on press. That is what makes the chords
usable: a shoulder held alone does nothing until it comes back up, so pressing
L2, then R2 a frame later, is unambiguously the chord instead of "4" followed
by "7".

Then: d-pad **Up/Down** chooses the difficulty (leading zero bits, 1-32, default
20, hold to repeat), **Cross** or **L2+R2** starts the search, **Cross** stops
it, **Start** goes back to the challenge, **Select** returns to the difficulty
screen.

## Sticks, and why there is an SPI driver here

Sixteen buttons for sixteen digits leaves no button for backspace, so the
analog sticks carry it: spin the right stick one full turn to delete, push the
left stick sideways to move the caret. That only works because this port does
*not* use the BIOS pad driver.

PlayStation pads boot in **digital** mode. A DualShock only reports stick
coordinates after the console sends it the config-mode and `0x44` set-analog
commands, and `InitPAD()` cannot send custom commands at all - PSn00bSDK says
so in its own controller example. So `spi_pad.c` (adapted from that example,
MPL-2.0, see `THIRD_PARTY_NOTICES.md`) polls the SPI bus itself at 250 Hz and
does the handshake in `pad.c`:

```
poll -> DIGITAL?          send CONFIG_MODE(1), READ
      -> CONFIG_MODE?     send CONFIG_MODE(1), SET_ANALOG(1,2), INIT_PRESSURE,
                               REQUEST_CONFIG, RESPONSE_CONFIG, CONFIG_MODE(0)
      -> ANALOG (0x73)    sticks live: type, buttons, rs_/ls_ axes
```

A plain digital pad never answers as CONFIG_MODE, so it is left alone after
three tries and the buttons are the whole interface (the stick hints disappear
from the screen). If a pad is left stuck in config mode by an interrupted
handshake, it is nudged back out once a second - without that it stops
reporting anything at all.

The driver owns the SPI bus, so the BIOS pad and memory card APIs cannot be
used alongside it. This port does not use memory cards.

## What the screen shows

* **Entry**: the challenge in two 32-digit lines, the digit count, which nonce
  byte order the challenge implies, and the keypad with the last digit
  flashing.
* **Difficulty**: the number, `expected N hashes` (`2^difficulty`) and, once a
  search has been timed, `at R H/s -> ~T`.
* **Solving**: hashes, current rate, average rate, elapsed, ETA and a progress
  bar, refreshed every 30 frames; the pad is still polled between 128-nonce
  chunks, so Cross stops it promptly.
* **Solved**: the decimal nonce (and its hex), the 64-character `response` in
  two lines of 32, the time, the rate, and how many hashes it took.

Both numbers on the last screen are what `pass-challenge` wants: the response
goes in the JSON body, the nonce goes with it as a decimal integer.

## The nonce order is not a detail

Anubis derives the nonce's byte order from the challenge itself: if the **last
byte of the raw challenge is `>= 0x80`** the nonce is written little-endian,
otherwise big-endian. It does this to defeat GPU mining; the solver has to know
the same rule or it will never find a valid answer. The entry screen prints
`ORDER BE` / `ORDER LE` from the last complete byte of what you typed, so a
transposed digit is visible before you spend a search on it.

## How the hash is fast enough to be interesting

A challenge is 32 bytes; with the 4-byte nonce the message is 36 bytes, padded
into a single 64-byte SHA-256 block. The padding and the length field never
change during a search, so `ps1_sha_setup()` builds those 64 bytes once and the
inner loop only patches the nonce word and runs 64 compression rounds.

The round macros in `sha256_ps1_rounds.h` are **generated** by
`tools/gen_ps1_sha256.py`: rounds 0-15 skip the message-schedule maths
entirely (the words are already in the block) and rounds 16-63 use a 4-deep
schedule window, which fits the register file without spilling. The first
word(s) of the result are checked against a mask, so most nonces never
materialise a full digest; only a hit is verified all 32 bytes.

Measured on a real PAL console (SCPH series, 50 Hz): **3.8 kH/s**, about 8.9k
cycles per digest ([`SPEED.md`](../../../SPEED.md#sha256-on-a-playstation-1-the-slow-end-with-a-controller)
has the comparison against the wasm, laptop and TPU kernels). DuckStation on a software renderer claims 4.6 kH/s, so the
emulator flatters this workload by ~20% - quote the console, not the emulator.

| difficulty | expected hashes | time at 3.8 kH/s |
|---:|---:|---:|
| 8 | 256 | 67 ms |
| 12 | 4,096 | 1.1 s |
| 16 | 65,536 | 17 s |
| 20 | 1,048,576 | 4m 36s |
| 24 | 16,777,216 | ~1h 10m |
| 28 | 268,435,456 | ~19.6 h |
| 30 | 1,073,741,824 | ~3.3 days |

Remember that these are averages: 37% of honest solves finish later than the
number in this table, and an occasional one comes home absurdly early (a "20
minute" difficulty was once solved in 45 seconds, a 1-in-27 draw).

## Correctness

`make hosttest` builds `sha256_ps1.c` and `test_host.c` with the host compiler
and checks:

1. eight known-answer vectors (32-byte LE and BE, 4-byte, 5-byte odd length,
   51-byte maximum, empty) against Python's `hashlib`;
2. a scan at every difficulty 1..20, where the hit's digest is re-verified
   from scratch;
3. `ps1_sha_format()`, the function that prints the `response`, against the
   same hex strings - the text Anubis reads is a tested string, not a screen
   decoration.

On the console the same self-test runs at boot; if it fails the program refuses
to solve and shows a red screen with the failing check, because a wrong digest
disguised as a solution is worse than no solution.

## Files

| file | contents |
|---|---|
| `main.c` | screens, pad handling, the scan loop |
| `sha256_ps1.c/.h` | one-block SHA-256, the nonce scan, `ps1_sha_format()` |
| `sha256_ps1_rounds.h` | generated round macros - do not edit |
| `sha256_ps1_vectors.h` | the known answers, from `hashlib` |
| `pad.c/.h` | pad state, DualShock handshake, stick axes |
| `spi_pad.c/.h` | the SPI controller driver (MPL-2.0, adapted from PSn00bSDK) |
| `fmt.c/.h` | integer formatting, because there is no `printf` |
| `ui.c/.h` | 320x240 double-buffered drawing: text, boxes, bars, 7-segment |
| `test_host.c` | the host test above |
| `iso.xml`, `system.cnf` | the disc layout for `mkpsxiso` |

## Layout note

The console outputs 320x240, and a television cuts roughly 16 pixels off the
top and bottom. Everything that matters is drawn inside `y = 16..222`; the
header starts at y=16 rather than 0 for that reason, and the keypad, hints and
notice line all fit above the bottom overscan. Emulators with overscan cropping
disabled will show the full framebuffer anyway.

Part of anubis-solver; MIT, see [LICENSE](../../../LICENSE).
