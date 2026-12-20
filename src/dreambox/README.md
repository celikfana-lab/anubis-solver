# Anubis on a Dream Multimedia DM500-S

A `sha256` solver for the DM500-S, shown through the **same 320-wide PS1 UI**
scaled to the box's 720x576 8bpp framebuffer. The Gemini/Enigma GUI is stopped,
the PS1-style screen takes the television, and a Python script on the PC sends
the challenge over TCP and receives the nonce and response back.

```
Python client  -- SCAN <hex> <bits> [start] [id] -->  DM500  -- nonce + response -->  Python client
                                                       |
                                                       +-->  TV: PS1-style hashes, rate,
                                                                ETA, progress bar, response
```

The challenge shape is the same one-block Anubis `sha256` message as the other
ports: `raw_challenge || uint32_nonce`, with the nonce little-endian when the
last raw byte is `>= 0x80`, big-endian otherwise.

## What it does on the television

The solver is a single freestanding PowerPC executable. At startup it:

1. opens TCP 8765;
2. writes `/var/etc/.dont_restart_enigma` and kills the running `enigma` and
   `gdaemon` processes, so the Gemini crash-restart loop leaves the screen alone;
3. maps `/dev/fb0` (vulcanfb, 720x576, 8bpp) and paints the PS1 layout;
4. listens for an ESP32-S3-style line protocol command.

A clean `QUIT` removes the marker, closes the framebuffer and exits. The image's
`rcS` loop then starts Enigma again. A hard kill leaves the marker in place; the
next boot removes it at the top of `rcS`, so a power cycle always brings the
normal TV UI back.

The solver only stops Enigma and gdaemon. It does not touch CCcam, the channel
list or the rest of `/var`.

### Screen states

| state | what is on the TV |
|---|---|
| `READY` | port, `SCAN` syntax, the command list and "ENIGMA IS STOPPED" |
| `SOLVING` | difficulty/nonce, `HASHES`, `RATE`, `AVERAGE`, `ELAPSED`, `ETA`, progress bar, `EXPECTED`/`DONE`, and the job id |
| `SOLVED` | nonce, the 32-byte response as two 32-hex-digit lines, time/rate, hashes/expected, and "RESULT SENT OVER TCP TO PYTHON" |

The colours are the PS1 roles (dark purple header, white text, teal progress
fill, pink-red footer). `vulcanfb` uses a 16-entry EGA fallback in entries
0..15; the port asks for a PS1-inspired cmap but only uses indices that still
look correct if a 2.6.9 driver ignores `FBIOPUTCMAP`.

![The DM500 solving screen, rendered from the same ui.c](../../docs/img/dreambox/dreambox-solving.png)

The other two rendered states are
[READY](../../docs/img/dreambox/dreambox-ready.png) and
[SOLVED](../../docs/img/dreambox/dreambox-solved.png). All three are host
renders of `ui.c`, not photographs of a television.

`make preview` renders the three screens on the host to PPM files under
`build/`, so the layout can be checked without a television.

## Build

The target is freestanding ELF32 big-endian PowerPC, statically linked with
`-nostdlib`. No glibc, no libgcc and no dynamic loader are used. The tiny
`minilib.c` provides string routines and `__udivdi3`/`__umoddi3` for the 64-bit
rate/ETA arithmetic.

Using the Debian/Ubuntu cross gcc:

```bash
sudo apt install gcc-powerpc-linux-gnu binutils-powerpc-linux-gnu
cd src/dreambox
make            # -> build/dreambox (about 68 KB)
make hosttest   # 10 core KATs + NIST abc + the PS1 difficulty-12 vector
make preview    # -> build/preview-{ready,solving,solved}.ppm
```

Using clang plus the PowerPC binutils:

```bash
cd src/dreambox
make CC=clang TARGET=--target=powerpc-linux-gnu \
     LD=/path/to/powerpc-linux-gnu-ld
```

`make` defaults to `powerpc-linux-gnu-gcc` and `powerpc-linux-gnu-ld`.

## Deploy and run

Copy `build/dreambox` to the DM500's RAM (for example `/tmp/dreambox`) and start
it in the background. On the test unit Enigma itself was starving the network;
with Enigma stopped the 68 KB binary transfers quickly and the solver's
command/result traffic is tiny.

```bash
# on the DM500
chmod +x /tmp/dreambox
start-stop-daemon -S -b -x /tmp/dreambox
```

The box needs no Python, no `libc` and no packages. The Python client lives on
the PC:

```bash
cd src/dreambox
python3 dreambox_client.py --host 192.168.1.64 ping
python3 dreambox_client.py --host 192.168.1.64 caps
python3 dreambox_client.py --host 192.168.1.64 status

# solve the PS1 port's difficulty-12 vector
python3 dreambox_client.py --host 192.168.1.64 scan \
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 12 ps1-test

# restore the Gemini UI and stop the solver
python3 dreambox_client.py --host 192.168.1.64 quit
```

The client prints every `LOG`, `SOLVED` and `PASS` line. `--timeout` controls
how long a silent scan wait is allowed (default 15 seconds; raise it for high
difficulties). The response and nonce are also returned as a JSON `SOLVED`
object and in the Anubis pass-challenge query form:

```
PASS id=ps1-test&response=<64 hex>&nonce=<decimal>&elapsedTime=<ms>
```

To stop a running scan without quitting, send `STOP` on the same connection
that sent `SCAN`; `STATUS` returns `running`, `tries`, `elapsed_ms`, `rate_hs`,
`difficulty`, `kernel` and (after a hit) `"solved":true`. One TCP connection owns
the job at a time.

## Protocol

The line protocol matches the ESP32-S3 port:

```
SCAN <hex> <bits> [start] [id]
STOP
STATUS
CAPS
PING
HELP
QUIT
```

- `SCAN`: `hex` is 2..102 even hex digits (normally 64 for a 32-byte challenge);
  `bits` is 1..32 leading zero bits. `start` is optional (default 0). `id` is
  optional, 1..63 of `[A-Za-z0-9._~-]`.
- Progress is one `LOG progress tries=<n> rate_hs=<r> pct=<0.0..100.0>
  eta_avg_s=<s>` line per second. As on the PS1 port, the ETA is the average
  remaining work (`2^bits` hash trials, not a deadline); past the average point
  the UI says `MORE (PAST AVG)` and quotes another full average span.
- A hit emits `LOG solved ...`, a `SOLVED {...}` JSON object with the complete
  challenge, nonce, response, attempts, elapsed time, rate and kernel, and the
  `PASS ...` query string.
- `STOP` emits `STOPPED {...}`; an exhausted 32-bit nonce space emits
  `EXHAUSTED {...}`.
- `CAPS` reports `anubis-dreambox`, target `dm500`, `sha-sw`, fb
  `720x576x8`, port 8765 and the one-block limits.

The `id` is echoed in both the JSON and the `PASS` query string, so a caller
can match concurrent jobs even though this port scans one at a time.

## Measured on the DM500-S

The test box is a DM500-S (IBM STBx25xx PowerPC 405, 252 MHz, 32 MB RAM, 8 MB
flash, Linux 2.6.9, Gemini 4.20, vulcanfb 720x576x8).

- The PS1 difficulty-12 vector returns nonce `1206` and response
  `00062e31d834e96a68e8095f4ffb2dc2aa07aa92ebeef233110f9b176f3a2eee`,
  matching `hashlib`.
- Five 5-second TCP scans at difficulty 32 (after a 3-second warm-up) measured
  **59.30 kH/s mean** (59.32 kH/s median, 59.22-59.34 kH/s range), about 4,250
  cycles per 64-byte-block digest at 252 MHz. Reproduce with
  `python3 benchmark.py --host 192.168.1.64`.
- A live difficulty-18 scan found nonce `91880` in 1.579 s (91,881 attempts,
  58.2 kH/s for that single solve) with progress logs and ETA. The host's
  `hashlib` matches the returned digest.
- The 8-bit framebuffer's solved-screen bytes were compared with the host
  preview and were byte-for-byte identical.
- No GPU, SIMD, CPU SHA extension or hardware acceleration is used; this is the
  portable C SHA-256 core running on a 252 MHz PPC 405.

## Files

| file | what it is |
|---|---|
| `main.c` | TCP server, protocol, solve loop, UI state changes |
| `platform.c/.h` | raw PowerPC syscalls, vulcanfb mmap/cmap, Enigma stop/restore, TCP |
| `ui.c/.h` | 720x576 8bpp PS1-style screen (same font/layout roles as the PS1 port) |
| `fmt.c/.h` | PS1 port's integer and rate/ETA formatters |
| `font8x8.h` | the shared 8x8 face, drawn at 2x |
| `palette.h` | PS1-inspired 16-colour cmap + EGA fallback indices |
| `minilib.c/.h` | freestanding `memcpy`/`memset`/`strlen` and 64-bit divide helpers |
| `anubis_core.c/.h` | Anubis one-block message builder, nonce endianness, digest checks |
| `sha256_soft.c/.h` | portable one-block SHA-256 |
| `start.c` | Linux/PowerPC `_start` |
| `test_host.c` | host KATs, NIST abc, PS1 d12 vector |
| `test_ui.c` | host renderer for the three UI states |
| `dreambox_client.py` | PC-side one-shot client for the line protocol |
| `benchmark.py` | sustained 5 s TCP benchmark at difficulty 32 |
| `Makefile` | cross build, hosttest and preview targets |
