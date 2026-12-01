# card/ — the RTL chip as a real PCIe device, and the software to drive it

The card is no longer a register-contract stand-in: `beyond/rtl/top/anubis_vchip.v`
is exposed as a **vfio-user PCI function**, QEMU attaches to it as a normal PCI
device, and the Linux driver in this directory talks to actual Verilog through
BAR0.  Argon2id, HashX and SHA-256 all run in RTL on the other side of that BAR.

```
 guest Linux                         host
 ------------                        ---------------------------------------
 anubis-chipctl / your program
     | ioctl
 /dev/anubis_pci                     QEMU
     | MMIO (BAR0)                     | vfio-user-pci
     +---------------- PCIe -----------+
                                       | Unix socket
                                       v
                                 beyond/build/obj_vchip/vchip
                                       | AXI4-Lite
                                       v
                                 anubis_vchip (Verilog)
                                   sha256_stream | hashx_pool | argon2_engine
```

## Files

| file | role |
|---|---|
| `../beyond/rtl/top/anubis_vchip.v` | the chip top: BAR0, challenge RAM, SHA-256, HashX pool, Argon2id |
| `../beyond/sim/vchip_main.cpp` | Verilator harness: BAR0 AXI master + vfio-user server + `--selftest` |
| `linux/anubis_pci.h` | BAR0 contract, ioctls, program/result structs (shared) |
| `linux/anubis_pci.c` | PCI driver: probe, self-test, `/dev/anubis_pci`, ioctls (module `beyond-anubis-solver.ko`) |
| `sdk/anubis_chip.[ch]` | small userspace library around the ioctls |
| `sdk/anubis_chipctl.c` | CLI: `id`, `selftest`, `sha`, `argon2`, `hashx`, `crowdsec`, `reg` |
| `vfio-user/` | locally built libvfio-user (+ `build.sh`, no root needed) |
| `tools/vchip_qemu_test.sh` | full pipeline: build, boot a VM, run all four algorithms, verify |
| `qemu/` | the older C register-contract device (kept for comparison/testing QEMU itself) |

## Run the real-RTL VM test

```bash
# once: build the Optimized Verilator in the checkout under test
cd /media/miku6/kubuntu_2404/home/miku/DOWN/pyani/verilator
autoconf && ./configure --disable-docs --disable-ccache && make -j8 bin/verilator_bin

# once: build libvfio-user (downloads json-c headers without root)
cd - && ./card/vfio-user/build.sh

# build the Verilator model, then boot the VM and run everything
make -C beyond vchip VERILATOR=/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/verilator/bin/verilator
./card/tools/vchip_qemu_test.sh
```

The kernel image is fetched from the distribution's `linux-image-$(uname -r)`
package into `card/test/kernel/` (the `/boot` copy is root-only), and the
initramfs is built in userspace.  Nothing needs root.

Expected tail:

```
  ok: driver created /dev/anubis_pci
  ok: driver/RTL SHA-256 self-test
  ok: SHA-256 tag matches hashlib
  ok: Argon2id tag matches the reference
  ok: HashX program tag matches the C reference
  ok: CrowdSec PoW tag matches the JS worker
  ok: CrowdSec nonce 20072 matches the JS worker
  ok: libanubis_solver.so opened /dev/anubis_pci
  ok: libanubis_solver.so ran a SHA job through BAR0
  ok: libanubis_solver.so card client ran the PoW
RESULT: PASS — QEMU PCIe -> vfio-user -> Verilator RTL -> guest driver
```

Without QEMU, the same RTL can be driven directly:

```bash
beyond/build/obj_vchip/vchip --selftest
```

## Benchmark

The RTL scanner is 67 cycles per CrowdSec candidate: **14.9 M candidates/s at
1 GHz**, or 3.0 M/s at 200 MHz per lane.  Full numbers and the CPU/QEMU
comparison are in [docs/bench-card.md](../docs/bench-card.md).

```bash
make -C beyond bench-crowdsec VERILATOR=/path/to/verilator/bin/verilator
python3 beyond/tools/bench_cpu.py --diff 20 --threads 16
```

## The universal `.so` can use the card

`libanubis_solver.so` now carries the userspace client for the driver, so a
program that already uses the library does not need `card/sdk`:

```c
#include <anubis-solver.h>

if (anubis_card_available()) {
    uint32_t nonce;
    uint8_t  tag[32];
    anubis_card_crowdsec_pow(salt, 12, 0, 100000, &nonce, tag, NULL);
}
```

The public entry points are `anubis_card_available()`,
`anubis_card_id()`, `anubis_card_run()`, `anubis_card_load_hashx()` and
`anubis_card_crowdsec_pow()`.  `anubis_crowdsec_pow()` also tries the card
first and falls back to the CPU path when no card is bound; the card hit is
re-checked on the CPU before it is accepted.

The kernel driver is still a kernel module — a `.so` cannot contain one.  The
module is built as:

```bash
make -C /lib/modules/$(uname -r)/build M=$PWD/card/linux modules
# -> card/linux/beyond-anubis-solver.ko
```

The VM test loads the `.so` itself and runs the CrowdSec job through
`anubis_crowdsec_pow()`:

```
VM: libanubis_solver.so card client
CARD available=1
CARD direct rc=0 nonce=20072 ms=1664.355
CARD highlevel rc=0 nonce=fhk tag=0003039c... ms=1592.683
CARD PASS
```

## Writing code for the chip (HashX)

HashX is a generated 512-instruction program, so "code for the chip" is literal
here.  The host writes four keys and 8 KiB of instructions through BAR0; each
HashX lane executes them from `hashx_pool`'s shared program RAM.

```bash
# turn one of the reference test programs into the text format the CLI reads
make -C beyond hx-program

# in the VM (or on a host with the card bound)
anubis-chipctl hashx /hx_prog0.txt 0 0
```

### CrowdSec PoW

The same driver runs CrowdSec's `salt || base36(nonce)` search:

```bash
anubis-chipctl crowdsec deadbeefcafebabe0011223344556677 12 0 100000
```

That is the reference vector from CrowdSec's `pow-worker.js`: nonce `20072`,
tag `0003039c…`.  The salt is the challenge's 32-hex-character string; the last
argument is the nonce budget (the 32-bit counter covers the server's
18/20/22-bit levels).

```
status   0x00000e06
hit      1
lz       14
hashes   20073
nonce    0000000000004e68
tag      0003039cf61c52de39921461b7f497b81e687899f7e3d08cc7c091454626f17b
```

The program file is:

```
k0                       # four 64-bit keys, hex
k1
k2
k3
ninstr tries             # 512 instructions, 1 nonce per lane
<2048 dwords, hex>       # {op, dst, src, imm32} per instruction
```

`beyond/tools/export_hashx_program.py` produces it from `hx_vectors.hex`.
The driver's `ANUBIS_IOC_LOAD_PROGRAM` ioctl takes the same data as
`struct anubis_program`; `anubis_load_program()` in the SDK is the wrapper.

## Job interface

Stable pointer for `ANUBIS_IOC_RUN` is `struct anubis_job`; the result is
returned in the same buffer as `struct anubis_result` (the SDK handles this):

```c
struct anubis_chip chip;
struct anubis_job job = {
    .algo = ANUBIS_ALGO_ARGON2ID,
    .challenge_len = 8,
    .nonce = 1,
    .difficulty = 0,
};
memcpy(job.challenge, "password", 8);

anubis_open(&chip, NULL);
struct anubis_result res;
anubis_run(&chip, &job, &res);          /* blocks until done */
/* res.tag, res.status, res.hashes */
```

| algo | RTL | tag |
|---|---|---|
| `ANUBIS_ALGO_SHA256` | `sha256_stream` + `sha256_core` | `SHA256(challenge || le64(nonce))` |
| `ANUBIS_ALGO_ARGON2ID` | `argon2_engine` (`M_COST` parameter) | Argon2id(password=challenge, salt=le64(nonce)) |
| `ANUBIS_ALGO_HASHX` | `hashx_pool` (4 lanes in the virtual build) | first lane whose tag has `difficulty` leading zero bits |
| `ANUBIS_ALGO_CROWDSEC` | `crowdsec_pow` | first base36 nonce where `SHA256(salt || nonce)` has `difficulty` leading zero bits |

The Verilator model defaults to `M_COST=64` so a hash is 43k cycles.  The real
parameter set is available with `make -C beyond vchip-real`, which recompiles
the model with `M_COST=19456`; one hash is then ~5.2M cycles.

## Register map

Low half is the original Anubis BAR0; the high half is the program loader.

| offset | | |
|---|---|---|
| `0x000` | R | ID, `0xA0B15C01` |
| `0x004` | RW | CTRL: `[0]` start, `[1]` abort, `[3:2]` algo |
| `0x008` | R | STATUS: busy, done, hit, leading zeros |
| `0x00C/0x010` | RW | NONCE low/high |
| `0x014` | RW | CHALLENGE_LEN (bytes, ≤256) |
| `0x018` | W | CHALLENGE_DATA at CH_INDEX, auto-increment |
| `0x01C` | RW | CH_INDEX |
| `0x020` | RW | DIFFICULTY (leading zero bits) |
| `0x024` | R | HASHES |
| `0x028/0x02C` | R | winning nonce low/high |
| `0x040..0x05C` | R | 32-byte tag, 8 words |
| `0x060..0x0F3` | R | the secret call (unchanged) |
| `0x0FC` | R | EGG signature |
| `0x100` | RW | PGM_ADDR (dword index) |
| `0x104` | W | PGM_DATA (assembles 128-bit instructions) |
| `0x108` | RW | PGM_NINSTR |
| `0x10C..0x128` | RW | KEYS[0..7] (four 64-bit keys, little-endian) |
| `0x12C` | RW | HX_TRIES (nonces per lane), or CrowdSec nonce budget |

## The older QEMU C model

`qemu/anubis_pci.c` implements the same low BAR0 map in C with a SHA-256
stand-in.  It is still useful for testing the PCI contract without Verilator:

```bash
./card/tools/qemu_card_test.sh
```

It is not the chip.  The vfio-user path above is the one that drives the RTL.
