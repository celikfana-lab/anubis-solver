# Benchmark: CrowdSec PoW on the card RTL vs the CPU

The card's CrowdSec path is a single `crowdsec_pow` scanner: one SHA-256 block
per candidate, 67 cycles per candidate.  The numbers below separate three
different things that are easy to mix up:

1. **RTL cycles** — what the hardware actually does, extrapolated to a clock.
2. **CPU in `libanubis_solver.so`** — the software path it replaces.
3. **The virtual card in QEMU** — Verilator + vfio-user + polling overhead, not
   silicon.

Reference vector used everywhere:

```
salt = deadbeefcafebabe0011223344556677
diff = 12 / 16 / 20
```

## Card RTL

`make -C beyond bench-crowdsec` compiles `crowdsec_pow` with Verilator and drives
it directly, counting cycles:

| diff | nonce | candidates | cycles | cycles/candidate | @ 1 GHz | @ 200 MHz |
|---:|---:|---:|---:|---:|---:|---:|
| 12 | 20072 | 20,073 | 1,344,891 | 67.00 | **14.93 M/s** | **2.99 M/s** |
| 16 | 66644 | 66,645 | 4,465,215 | 67.00 | **14.93 M/s** | **2.99 M/s** |
| 20 | 464295 | 464,296 | 31,107,832 | 67.00 | **14.93 M/s** | **2.99 M/s** |

The digest for diff 12 is the same as `pow-worker.js`:

```
0003039cf61c52de39921461b7f497b81e687899f7e3d08cc7c091454626f17b
```

Verilator simulation speed on this host is ~0.075 M candidates/s; the
`1 GHz` column is the meaningful hardware number, not the simulator's.

## CPU path in `libanubis_solver.so`

`beyond/tools/bench_cpu.py`, no card bound, same salt and nonce budget:

| diff | threads | nonce | candidates | median wall | candidates/s |
|---:|---:|---:|---:|---:|---:|
| 12 | 1 | fhk | 20,072 | 1.57 ms | 12.8 M/s |
| 12 | 16 | k92 | 26,246 | 0.48 ms | 54.5 M/s |
| 16 | 1 | 1ff8 | 66,644 | 5.53 ms | 12.1 M/s |
| 16 | 16 | 1ff8 | 66,644 | 0.73 ms | 91.5 M/s |
| 20 | 1 | 9y93 | 464,295 | 40.0 ms | 11.6 M/s |
| 20 | 16 | 9y93 | 464,295 | 6.69 ms | 69.4 M/s |

The 16-thread numbers move ±20% with other load on the host; they are a
throughput comparison, not a stable microbenchmark.

## The virtual card in QEMU

`.so` → `/dev/anubis_pci` → QEMU vfio-user → Verilator RTL, same 20,073
candidates:

```
CARD direct    rc=0 nonce=20072 ms=1694.742   -> 11.8k candidates/s
CARD highlevel rc=0 nonce=fhk   ms=1731.508   -> 11.6k candidates/s
```

Almost all of that is the emulation round trip: a BAR0 status read advances
5,000 Verilator cycles, and the driver sleeps between polls.  It says the
interface works, not how fast the chip is.

## What the numbers mean

- **One RTL scanner ≈ one CPU thread**: both are about 12–15 M candidates/s.
- A 16-thread CPU is ~55–90 M candidates/s, so one scanner does not beat a
  modern desktop.  The card wins only by instantiating many scanners: 16 lanes
  at 200 MHz is ~48 M/s, 16 lanes at 1 GHz is ~239 M/s.
- The card does not touch DRAM for this workload: the message is one 64-byte
  block and the SHA core is local.  That is why the per-candidate cost is a
  flat 67 cycles from difficulty 12 to 20.
- The virtual PCIe path is ~1,000× slower than the RTL estimate; do not use the
  QEMU number as a hardware benchmark.

## Reproduce

```bash
# RTL cycles and the 1 GHz/200 MHz extrapolation
make -C beyond bench-crowdsec \
  VERILATOR=/media/miku6/kubuntu_2404/home/miku/DOWN/pyani/verilator/bin/verilator

# CPU path
python3 beyond/tools/bench_cpu.py --diff 20 --threads 1
python3 beyond/tools/bench_cpu.py --diff 20 --threads 16

# full virtual card (SHA + CrowdSec) through the .so
./card/tools/vchip_qemu_test.sh
```
