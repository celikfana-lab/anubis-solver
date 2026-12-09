# Anubis on a Nintendo 3DS (bare metal FIRM)

A `sha256` solver for the **Old 3DS family** — Old 3DS, Old 3DS XL/LL and 2DS
— built the way GodMode9 is built: a FIRM that
boot9strap loads, its own ARM9 and ARM11 sections, its own LCD/PDC, pad and
SHA-engine code. There is no libctru, no citro3d, no picasso, no Luma, no
3DSX, no kernel and no services.

```
boot9strap --(boot.firm)--> ARM9:  SHA engine + software on odd nonces
                             ARM11: LCD/UI + software on even nonces
                                        |
                                        +--> nonce + 32-byte response
```

The **top LCD shows the anti-anti-ai mascot** (a generated 400x240 BGR8
framebuffer in `assets/mascot.bin`). The **bottom LCD is the UI**: a 40x30 text
console, the 64-digit challenge, a 4x4 hex keyboard, and the live total/ARM11/
ARM9 rates. The model the MCU reports (`Old 3DS`, `Old 3DS XL`, `2DS`, …) is on
the bottom screen, so an XL is identified rather than assumed.

## What the hardware actually offers

| block | what this port does with it |
|---|---|
| **SHA** (`0x1000A000` from the ARM9, used by Boot9/Process9, documented on 3dbrew) | the accelerator: SHA-256, SHA-224 and SHA-1; SHA-256 mode, `SHA_CNT` bit 0 busy/start, bit 1 final round, bit 3 big-endian digest, 64-byte FIFO. The ARM9 feeds the 36-byte Anubis message and reads the 32-byte digest. |
| **ARM9** (134 MHz) | runs the SHA engine over odd nonces, and verifies every candidate with the portable software core. |
| **ARM11** (268 MHz, core 0) | brings up the LCDs and PDC, draws the UI, reads the pad, and runs the portable software SHA over even nonces. |
| **PICA200** | scans the framebuffer out. It is *not* a SHA accelerator: the shader ALUs are fixed/float with no 32-bit integer rotate/xor, so SHA-256 cannot be expressed there at a useful rate. The GPU is used for what it is good at, the display. |
| **DSP, SD, Wi-Fi, camera, second ARM11 core** | untouched. |

The two CPUs search complementary parity classes, so neither has to allocate
ranges: the ARM11 tries nonce 0, 2, 4, …, the ARM9 tries 1, 3, 5, …. A hit is
written to a small mailbox in AXI WRAM at `0x1FFFF000`; the ARM11 re-hashes it
with the software core before accepting it.

The ARM11 CPU is therefore already doing half the search in software, on every
run. The ARM9 CPU is doing the other half: it builds each 36-byte message,
drives the SHA engine's FIFO/final/read registers, and re-verifies hits. If you
want the *whole* search on the CPUs, **X** on the menu switches the ARM9 from
the SHA engine to software; then both ARM11 and ARM9 are hashing in software.
That mode also runs with the ARM9 MPU and D/I caches enabled, so it is not the
uncached crawl it would otherwise be. **AUTO** (X again) is the engine on the
ARM9 plus software on the ARM11.

The SHA engine is driven from the **ARM9**, where 3dbrew documents it and
where GodMode9 uses it. libn3ds also exposes an ARM11 alias (`0x10101000`,
FIFO `0x10301000`); this tree compiles that path only for the optional
`ANUBIS_3DS_ARM11_SHA` experiment. The default build does not probe an
unverified window during bring-up — if that window is not mapped on a given
console, a probe is a data abort, not a fallback.

## Build

Requires devkitARM (`arm-none-eabi-gcc`). On a normal devkitPro install:

```bash
export DEVKITARM=/opt/devkitpro/devkitARM
make            # -> build/anubis-solver.firm (tools/mkfirm.py)
make firmtool   # -> build/anubis-solver-firmtool.firm (firmtool, Luma's way)
make dist       # firmtool + replace the checked-in anubis-solver.firm
make hosttest   # the portable core + the SHA-engine model on this PC
make size       # section sizes and ELF entrypoints
make clean
```

`make` builds two freestanding images and packs them with `tools/mkfirm.py`.
The **checked-in `anubis-solver.firm` is made by `make dist` with firmtool
1.4** (the same tool Luma uses); `anubis-solver.firm.sha256` verifies it.
The default `make` stays dependency-free and produces an equivalent image.

| section | load address | entry | copy | what |
|---|---|---|---|---|
| ARM9 | `0x08006000` | `0x08006000` | NDMA | 6.7 KiB: start, worker, software SHA, SHA driver |
| ARM11 | `0x1FF80000` | `0x1FF80000` | XDMA | 16 KiB: start, flat MMU, LCD/PDC/MCU/pad, UI, software SHA |

The ARM9 image stays below `0x08080000` because `0x08080000-0x0809FFFF` is the
boot9/boot11 mirror. The ARM11 image stays below `0x1FFFF000`, the mailbox
page. The FIRM header carries a correct SHA-256 for each section and a zero
RSA signature; boot9strap patches the signature check.

`make hosttest` is the part that can be checked without a console: the NIST
vectors, every Anubis known answer, the nonce byte-order rule, the
leading-zero test, and the SHA-engine model on every KAT.

## How the `.firm` is made (and Luma's way)

The FIRM header is 0x200 bytes: `FIRM`, boot priority, ARM11 entry, ARM9
entry, 0x30 reserved bytes, four 0x30-byte section headers (offset, load
address, size, copy method, SHA-256), then a 0x100-byte RSA signature area.
Sections follow at 0x200, each padded to a 0x200 multiple because boot9strap's
`checkFirmHeader()` rejects anything else.

`make` uses `tools/mkfirm.py` for this: it reads the two flat binaries, pads
them with zeros, writes the header with the correct hashes, and checks
boot9strap's alignment/range/entrypoint rules before writing the file.

Luma3DS does not hand-roll the header. Its `Makefile` calls **firmtool**:

```bash
firmtool build boot.firm \
    -D sysmodules/sysmodules.bin arm11/arm11.elf arm9/arm9.elf k11_extension/k11_extension.elf \
    -A 0x18180000 -C XDMA XDMA NDMA XDMA
```

firmtool reads the ELF program headers, takes each entrypoint and load
address, pads each section to 0x200 with `0xFF`, hashes it, writes the same
0x200 header, and stamps a canned RSA signature. Luma has four sections; this
port has two.

That path works here too:

```bash
make firmtool        # needs `firmtool` on PATH (pip install firmtool)
make dist            # the same, then refresh anubis-solver.firm + .sha256
# or: make USE_FIRMTOOL=1
```

It was run against these ELFs and produced a valid 25,600-byte FIRM with the
same entrypoints and section sizes; the only differences from the default
packer are `0xFF` padding and the canned signature. boot9strap's chainloader
checks the section hash, size/offset alignment and entrypoint ranges, not the
signature, so either image boots.

### fastboot3DS and error -15

fastboot3DS installs to FIRM0 and checks every section against a boot
whitelist (`source/arm9/firm.c`): the ARM9 range starts at `0x08000040`
because the first 0x40 bytes hold the exception vectors. A FIRM whose ARM9
section starts at `0x08000000` is rejected with **error -15**, before the
hash is even checked.

The ARM9 image here therefore loads and enters at **`0x08006000`** (the same
address Luma3DS uses), size `0x1C00`, which is inside the whitelist. The ARM11
section is unchanged at `0x1FF80000`. With that layout the same FIRM satisfies
boot9strap, fastboot3DS and Luma's chainloader.

## Install / run

This is a **`boot.firm` payload**, the same slot GodMode9 and Luma use. Copy
`build/anubis-solver.firm` to the SD card as `boot.firm` (or select it from a
FIRM-aware chainloader). Back up the existing `boot.firm` first:

```bash
cp /path/to/sd/boot.firm /path/to/sd/boot.firm.bak
cp build/anubis-solver.firm /path/to/sd/boot.firm
```

To return to the old setup, restore the backup. The port does not install or
modify anything on NAND.

## Controls

| button | keyboard screen | solving | result |
|---|---|---|---|
| D-pad | move between the 16 hex keys | — | — |
| A | type the selected hex digit | stop | solve again |
| B | delete the last digit | — | back to the keyboard |
| START | solve (needs exactly 64 digits) | — | — |
| Y | load the built-in demo vector | — | — |
| X | ARM9: SHA engine <-> CPU only | — | — |
| L / R | difficulty down / up (1..32) | — | — |
| SELECT | clear the challenge | — | — |

The on-screen keyboard is the 4x4 hex pad; navigate it with the d-pad and press
**A** to append. There is no touch driver in this build.

The built-in vector is `01 23 45 67 89 ab cd ef` repeated four times (the
PS1/PS2 vector; its last byte is `ef`, so the nonce is little-endian). At
difficulty 12 its first hit is nonce `1206` with response
`00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2e` (the same
vector the PS2 port uses). The result screen prints the nonce and the
`response` you paste back into the Anubis page.

## Status, honestly

* The images build; `make hosttest` passes all 28 checks on this PC.
* The first hardware boot reported **92,766 H/s** in the UI (total over both
  cores on an Old 3DS XL). The current build reports **181,001 H/s** on the
  same console, 1.95x that first run. The mascot/bottom-screen/keyboard build
  is newer than the first run.
* `X` on the menu switches the ARM9 between the SHA engine and CPU-only; the
  CPU-only path runs with the ARM9 MPU and D/I caches enabled.
* Old 3DS, Old 3DS XL/LL and 2DS share the SoC, PDC timing and LCD/MCU power
  sequence used here; the model byte is read over I2C and shown on screen.
  New 3DS/XL and New 2DS XL are detected but this build does not enable the
  804 MHz clock or the extra cores, so treat them as untested.
* The FIRM header, hashes and entrypoints are verified by the packer, not by
  booting a console.
* Both rates above are UI reports, not a benchmarked tier. SPEED.md does not
  get a 3DS row until the rate is reproduced with the per-core readout on a
  second boot. The first bring-up should check, in this order: the LCDs
  come up; the ARM9 line says `PASS` for the SHA engine; the ARM11 software
  benchmark prints a plausible rate; the built-in vector finds nonce 1206; the
  response matches the table above.

### Known limits

* One SHA-256 block per nonce: `raw_len + 4 <= 55`, `ANUBIS_MAX_RAW` is 51.
  Anubis' wasm `sha256` challenge is normally a 32-byte `random_data`, so the
  hot path is 36 bytes. A longer raw challenge is rejected by the core, not
  silently truncated.
* The editor edits a 32-byte challenge (64 hex digits).
* Only the top LCD is initialised; there is no SD, network, RTC or power
  driver. Power-off/reboot buttons are not implemented.
* New 3DS runs at 268 MHz here unless a clock setup is added later; the
  on-screen rate assumes 268.111856 MHz.
* No exception handlers: a bug is a hang, not a crash dump. That is normal for
  a payload of this size but it is the first thing to add for bring-up.
* The LCD/MCU sequence is the one Luma3DS uses before launching a FIRM, done
  from the ARM11 with no Luma present. If a particular console needs the LCD
  controller probe (GodMode9 reads the panel IDs before resetting), add it to
  `screen_init()`.

## Files

| path | contents |
|---|---|
| `common/anubis_core.c` | Anubis block construction, nonce placement, leading-zero test, KATs (shared with the ESP32 port) |
| `common/sha256_soft.c` | portable SHA-256 + the H0-only hot path |
| `common/sha256_hw.c` | the SHA engine driver (ARM9 default, optional ARM11 alias, host model) |
| `common/mini.c` | the four libc routines a `-nostdlib` image needs |
| `arm9/` | ARM9 start, SHA-engine + software worker |
| `arm11/` | ARM11 start, MMU, LCD/PDC/MCU/pad/time, UI and software worker |
| `shared/shared.h` | the AXI WRAM mailbox |
| `tools/mkfirm.py` | the FIRM packer |

## Licence

MIT, like the rest of `anubis-solver`. The register facts come from
[3dbrew](https://www.3dbrew.org/wiki/Main_Page) (`SHA Registers`, `FIRM`,
`GPU/External Registers`, `LCD Registers`), and the sequences were
cross-checked against GodMode9, Luma3DS and libn3ds sources. No code from
those GPL projects is copied; the driver and UI here are original MIT code.
