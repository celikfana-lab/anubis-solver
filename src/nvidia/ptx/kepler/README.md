# Kepler (GK104 / GK110) PTX tier

The `src/nvidia/ptx` kernels target `.target sm_75`. This directory holds the
same SHA-256 PoW kernel retargeted for the Kepler cards that driver `470.x` is
the last to support, plus an offline check that needs neither a GPU nor `ptxas`.

## Read this before planning an "open source driver" for a GTX 770

A GTX 770 is **GK104, compute capability 3.0 (`sm_30`)** — not 3.5. The 3.5
parts are GK110 (GTX 780/Ti, Titan, K20/K40). The probe script reports the real
number; do not assume 3.5 because the card is "Kepler".

There is **no open-source kernel driver that runs CUDA on Kepler**:

| Option | CUDA? | Why |
|---|---|---|
| nouveau | no | display/PM/compute via its own NVIF objects; no CUDA runtime, no `libcuda` path |
| `nvdriver` (Rust, 580.x) | no | explicitly scoped to Maxwell and newer (`arch <= 0x15` is cut off) |
| NVIDIA 470 kernel modules | yes | the open shim (MIT/GPL `kernel/` sources) + the prebuilt `nv-kernel.o_binary` |

So the Kepler stack is: **470.256.02 modules (what `KelpBlock/` holds) + a
CUDA 11.x-or-older userspace + PTX for `sm_30`**. "Open source" applies to the
shim, not to the hardware core; that is also true on Maxwell+ for the
proprietary module, and the fully-open GSP path starts at Turing.

## Toolchain constraint that actually bites

`ptxas` dropped `sm_30` in CUDA 11.0 (Kepler 3.5 lived on until CUDA 11.8, and
CUDA 12 removed Kepler entirely). Two working paths:

1. **PTX JIT (no `ptxas` needed).** Ship the `.ptx` text, let 470's JIT compile
   it at load. The JIT speaks PTX ISA **7.4 and older**, hence the
   `.version 6.5` header here. This is the least fragile path.
2. **Ahead-of-time cubin.** `ptxas` from **CUDA 10.2** (`-arch=sm_30`) — the
   last toolkit that accepts the target. The resulting SASS loads on 470,
   because the ISA has not changed for the part.

Do not try CUDA 11/12 `ptxas` on `sm_30`: it errors out on the arch, and
`ptxas -arch=sm_35` produces a cubin the GTX 770 cannot run.

## Files

| file | purpose |
|---|---|
| `mk_kepler_ptx.py` | rewrites `../sha256_pow.ptx` to `.version 6.5` / `.target sm_30` or `sm_35`, and refuses to emit if the body uses anything Kepler lacks |
| `sha256_pow_sm_30.ptx`, `sha256_pow_sm_35.ptx` | generated outputs, checked in like the other PTX files |
| `test_kepler_ptx.py` | runs both through `../ptxsim.py`, compares digests to `hashlib`, asserts the header and the instruction set |
| `probe_gk104.sh` | read-only fact collection for the target box |

## Run

```bash
python3 src/nvidia/ptx/kepler/mk_kepler_ptx.py                  # sm_30
python3 src/nvidia/ptx/kepler/mk_kepler_ptx.py --arch sm_35     # GK110
python3 src/nvidia/ptx/kepler/test_kepler_ptx.py
```

Offline test result on the authoring host: both arches pass every kernel and
midstate check against `hashlib`.

## What is *not* done here

- No driver work: loading `nvidia.ko` and verifying the JIT on the 770 has to
  happen on the 770. `probe_gk104.sh` is the first step.
- No benchmark: Kepler's SHA-256 rate has to be measured, not extrapolated from
  Turing. `hashx` and `argon2id` are not retargeted yet; `sha256_pow` is the
  one kernel whose instruction mix is already Kepler-legal.
- No `RMSystemCrashOnEccDBE`, no deliberately crashing module. If you need a
  panic for kdump testing, the kernel already ships one: `CONFIG_LKDTM` and
  `/sys/kernel/debug/provoke-crash/`, in a disposable VM.
