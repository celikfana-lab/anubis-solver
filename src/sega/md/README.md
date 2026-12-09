# Anubis on a Sega Mega Drive / Genesis

A `sha256` solver for the Sega Mega Drive: a 7.6 MHz Motorola 68000 with 64 KB
of work RAM, a 320x224 VDP and a Z80 that is doing the music. You type the
challenge with the pad, it scans nonces, and it prints the nonce and the
`response` you paste back into the Anubis page.

```
Anubis page  --(64 hex digits, by hand)-->  Mega Drive  --(nonce + response)-->  Anubis page
```

The Z80 plays an XGM2 arrangement of Tobu - Candyland while the 68000 scans,
which is what the Z80 is for: the music does not cost a single hash.

## Build

```bash
make                 # -> out/rom.bin (128 KB padded image)
make hosttest        # the SHA-256 KATs on your PC, no SDK or console needed
make clean
```

SGDK is expected at `../../../../sgdk` (this checkout sits beside an SGDK tree);
override it:

```bash
make GDK=/path/to/SGDK
```

The build needs a `m68k` GCC (the Makefile prefers `m68k-elf-*` and falls back
to Debian/Ubuntu's `m68k-linux-gnu-*`), Java for SGDK's resource tools, and
`m68k` binutils. SGDK 2.11 ships a `libmd.a` built with GCC 13; the Makefile
links its fat objects with `-fno-lto` so a newer GCC does not reject the LTO
bytecode. It also disables GCC's store merging: on a 68000, merged 32-bit
stores to a `char` buffer on an odd stack offset are an address error, and
GCC 15 will happily generate one.

Emulator: `blastem out/rom.bin`. A real console needs a flash cart or an
Everdrive; the image is a plain 128 KB ROM.

## Controls

| input | meaning |
|---|---|
| d-pad | move around the 4x4 hex keypad; on the difficulty screen, up/down changes the leading-zero-bit difficulty |
| A | type the highlighted hex digit |
| B | delete the last digit / back to the challenge |
| C or START | next: parse the challenge and go to difficulty; on difficulty, start solving |
| START (solving) | stop and return to difficulty |
| START (solved) | enter a new challenge |
| A (solved) | solve the same challenge again |
| MODE (6-button pad) | mute / unmute the Z80 music |

The 16 hex digits are on screen, so nothing has to be memorised. A 3-button pad
works for everything except MODE; a 6-button pad only adds the mute key.

## The screens

`tools/gen_md_ui.py` draws four 320x224 BG_B images (entry, difficulty,
solving, solved) plus a ten-digit 24x32 gold font and two solid UI tiles. The
SGDK 8x8 font is overlaid on BG_A, so the C code only draws values. The
backgrounds use one 16-colour palette (PAL1), text is white (PAL0), gold
(PAL2) and red (PAL3). Regenerate the art with:

```bash
python3 tools/gen_md_ui.py
```

## Music: MIDI -> VGM -> XGM2

XGM2 is a Z80-only FM/PSG player and its input is VGM. The supplied song is a
MIDI file, so `tools/midi2vgm_md.py` does the missing step:

```bash
python3 tools/midi2vgm_md.py "Tobu - Candyland.mid" \
    src/sega/md/res/music/candyland.vgm
```

The converter gives the first track (piano) FM channels 0-4, with five voices
and oldest-note stealing, and sends the sparse guitar/synth tracks to the three
PSG square channels. It writes a version-1.50 VGM (YM2612 + SN76489) with no
PCM samples; `res/music.res` hands that to rescomp, which runs `xgm2tool` and
links the compiled XGC into the ROM. The driver runs entirely on the Z80, so it
does not take time away from the hash.

The song is **Tobu - Candyland**, supplied by the person who asked for this
port. It is not covered by the project's MIT licence; keep that in mind before
redistributing the ROM.

## Measured rate

Blastem 0.6.3.4, NTSC, 60 fps: **144 H/s** (~53k cycles per digest) with the
portable C SHA-256. The scan is time-sliced to 1/60 s so the pad and the screen
keep answering; a real 7.67 MHz console should be in the same ballpark, though
the emulator's 68000 timing is not a substitute for a real one.

At that rate: difficulty 13 is about a minute, difficulty 16 about 8 minutes,
difficulty 20 about 2 hours, difficulty 24 about 33 hours. It is a 1990
console, not a GPU.

## Self-test

At boot the console runs the same eight known-answer vectors as the PS1 port
(LE/BE, 4-byte, 5-byte odd length, 51-byte maximum, empty) plus a scan at
difficulty 8. If any digest disagrees, it refuses to mine and shows the failing
check. `make hosttest` runs the same test on the host.

A difficulty-12 known answer (the same one as the PS1 port):

```
challenge   0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
nonce       1206        (0x000004b6)
response    00062e31d834e96a68e8095f4ffb2dc2
            aa07aa92ebeef233110f9b176f3a2eee
hashes      1,207
```

## Anubis-specific part

The nonce is appended as a 4-byte integer and is little-endian when the last
byte of the raw challenge is `>= 0x80`, big-endian otherwise. The entry screen
shows the order it inferred (`ORDER LE` / `ORDER BE`). The message is always
one 64-byte block (32-byte challenge + 4-byte nonce), so `sha256_md.c` builds
the padding and length once and the scan only patches the nonce word.
