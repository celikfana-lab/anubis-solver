# Anubis on MS-DOS

A `sha256` solver for plain MS-DOS: 16-bit real mode, VGA mode 13h, no
extender, no network stack, no browser. It is the PS1/PS2 port's UI and flow on
the platform that came before them.

```
Anubis page  --(64 hex digits, by hand)-->  DOS PC  --(nonce + response)-->  Anubis page
```

The screen is the consoles' 320-wide layout: coloured header, a 4x4 keypad of
coloured cells, seven-segment difficulty digits, the live hash rate, a progress
bar, and a footer that names the engine.

![The entry screen with the keypad and the built-in vector loaded](../../docs/img/ms-dos/dos-entry.png)

![A solved test vector, checked against the hardcoded answer](../../docs/img/ms-dos/dos-solved.png) Text is an 8x8 face so the whole UI is
rectangles and glyphs, the same way the PS1 port draws it.

## Build

The compiler is [Open Watcom 2.0](https://github.com/open-watcom/open-watcom-v2/releases),
which runs on a modern Linux host and emits a real 16-bit DOS executable. The
snapshot tarball works as unpacked; point `WATCOM` at it:

```bash
make WATCOM=/opt/watcom     # -> ANUBIS.EXE (16-bit DOS, ~38 KB)
make hosttest               # the SHA-256 known answers, on this machine
make run                    # ANUBIS.EXE in DOSBox
make clean
```

`make hosttest` needs nothing but a host C compiler: `sha256.c` is plain C and
its known-answer vectors are checked against `hashlib` output, so the part that
matters can be verified without DOS.

## Controls

| key | what it does |
|---|---|
| `0`-`9`, `a`-`f` | enter a hex digit of the challenge |
| `BACKSPACE` | delete the last digit |
| `TAB` | load the built-in test vector |
| `ENTER` | next screen / start solving / solve again |
| `UP`, `DOWN` (or `+`, `-`) | change the difficulty |
| `ESC` | back, or stop while solving |

The built-in vector is the same one the PS2 port uses:

```
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Its last byte is `0xef`, so the nonce is little-endian. At difficulty 12 the
answer is nonce `1206` with response
`00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee`, and the
result screen checks it against the hardcoded table for difficulties 1..32 and
prints `KNOWN ANSWER: PASS`.

## How it works

An Anubis `sha256` message is `raw_challenge || uint32_nonce`. With a 32-byte
challenge that is 36 bytes, so the whole hash is one 64-byte block: the padding
and the bit length never change during a search. `sha256.c` builds that block
once, and the scan patches one 32-bit word and runs the 64 rounds - the same
one-block trick as the PS1 and PS2 ports, and the same generated round macros
(`sha256_rounds.h`) and known answers.

The UI draws into a shadow buffer and copies it to `A000:0000` during the
vertical retrace, so a redraw does not show a half-cleared screen; the consoles
get that from their double-buffered framebuffers. The screen is only redrawn
when something actually changed, which is what keeps a mode 13h UI from
flickering.

`font8x8.h` is generated from a Linux console PSF font by
`tools/gen_dos_font.py` (an 8x16 face downscaled to 8x8); it is checked in.

## Speed

The rate is shown in H/s below 1 kH/s and kH/s above it. Do not quote a DOSBox
number as a DOS number: DOSBox's cycle model decides the result, not the
program. Set `cycles max` in DOSBox (`make run` does) or run it on a real 486
and read the figure off the screen. For reference, `-ot -3` 16-bit Watcom C does
one compression in the tens of thousands of cycles - the PS1 port's 8,900-cycle
figure comes from hand-written assembly, not from a 16-bit C compiler.

## Files

| file | what it is |
|---|---|
| `main.c` | the UI state machine, keypad, known-answer table, timing |
| `ui.c/.h` | mode 13h drawing: rectangles, 8x8 text, seven-segment digits, bars |
| `sha256.c/.h` | one-block SHA-256, the scan loop and the self-test |
| `sha256_rounds.h` | generated round macros (shared shape with the PS1 port) |
| `sha256_vectors.h` | known answers from hashlib |
| `font8x8.h` | generated 8x8 text face |
| `test_host.c` | the host known-answer and scan checks |
| `Makefile` | Open Watcom build, host test, DOSBox run |
