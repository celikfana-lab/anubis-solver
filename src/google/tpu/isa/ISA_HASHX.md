# HashX → Pufferfish (pxc) raw-ISA JIT (`gen_hashx_pf.py`)

HANDOFF §9 open item 5, built on top of `pfisa_runtime.py`. **No TPU silicon
was attached; verification is (a) semantic vs `hashx.c`, (b) byte-exact vs
libtpu's own slot encoders.** What still needs hardware is listed in
`gen_hashx_pf.PENDING_ON_SILICON` and printed by the test.

## Use

```python
import sys; sys.path.insert(0, "src/google/tpu/isa")
from pfisa_runtime import Lib
import gen_hashx_pf as G

# keys[4] u64 + prog (4*count u32: opcode,dst,src,imm32) + count come from
# hashx_export() in src/hashx/hashx.c (see test_hashx_pf.py for a ctypes shim)
jr = G.jit(keys, prog, count)          # JitResult
ir = jr.program                        # my slot-IR (pf_sim.Insn)
img = jr.image(Lib())                  # raw concatenated 51-byte pxc bundles
print(jr.stats(), jr.peak_vregs)
```

**Runtime input:** per-lane nonce. Each 8x128 lane is an independent nonce;
place u32 nonce in vreg `jr.nonce["nonce_lo"]` (lane-per-nonce), `nonce_hi=0`.
**Outputs** (`jr.outs`, 8 vregs): `w0.lo,w0.hi,w1.lo,w1.hi,w2.lo,w2.hi,
w3.lo,w3.hi`; digest = LE `w0..w3`. `halt`. **Re-verify any hit with
`hashx_hash()`.** Difficulty check + result store not included.

## Verify

```bash
python3 src/google/tpu/isa/test_hashx_pf.py     # needs gcc; libtpu for encoding
```

Checks, 8 parallel lanes, several challenges, boundary nonces:

* slot-IR (pf_sim) digest == `hashx.c::hashx_hash`, bit-for-bit;
* every emitted slot op -> 51-byte pxc bundle via libtpu `EncodeImpl`;
* raw image = concatenated 51-byte bundles.

## What the JIT emits (slot-IR → pxc)

| slot-IR | pxc |
|---|---|
| `vadd` | `VectorAlu0` case 6 `vadd.8x128.s32` |
| `vsub` | `VectorAlu0` case 7 `vsub.8x128.s32` |
| `vand` | `VectorAlu0` case 8 `vand.8x128.u32` |
| `vor` | `VectorAlu0` case 9 `vor.8x128.u32` |
| `vxor` | `VectorAlu0` case 10 `vxor.8x128.u32` |
| `vshll` | `VectorAlu1` case 30 `vshll.8x128.s32 dest,vx,vy` |
| `vshrl` | `VectorAlu1` case 31 `vshrl.8x128.s32 dest,vx,vy` |
| `vshra` | `VectorAlu1` case 32 `vshra.8x128.s32 dest,vx,vy` (unused) |
| `veq32` | `VectorAlu0` case 38 `veq.8x128.s32` |
| `vne32` | `VectorAlu0` case 39 `vne.8x128.s32` |
| `vmov` | `vadd d,a,zero` (no verified `MoveDataUnchanged` case) |
| `halt` | `Scalar0` case 6 `shalt` |

**No pxc `vsel`** — select is bitwise `f ^ (m & (t ^ f))`. **No integer vector
multiply** — pxc has none (HANDOFF §3 Q1); `_mul32` emits a verified shift-add
sequence. **No external constant mechanism** — `zero/one/allones` synthesized
(`vsub`,`veq`,`vsub`,`vor`) and any u32 const built recursion-free from `one` +
`vshll`-by-1 + `vor`. Shift amount read from `vy` (const register). Per-lane
branch handled by **body-duplication + bitwise per-lane select**, not a pxc
branch; `enable`/`result` per lane.

## Faithful port (hashx_pjrt.c)

* `init_state`: SipHash-2-4-ctr-512 (`k`, `0xee`, `0xdd`, nonce) — verified.
* `sipround`: hashx.c `SIPROUND` order — verified.
* `exec_op` 11 ops; `result` u32 updated by UMULH/SMULH; `ADD_C/XOR_C`
  sign-extend i32→u64; `ADD_RS` `imm&63`.
* branch: 16 blocks × 32; `[32k]`, TARGET `32k+1`, body `32k+2..16`, BRANCH
  `32k+17`, tail `32k+18..31`; snapshot `r2` **after** first body; body
  re-emitted + `select`; per-lane `enable`, cleared once; `(result & imm)==0`.
* finalize `+k0,k1,k2,k3`, `sipround` on `r0..3`/`r4..7`, `w=r0..3 ^ r4..7`.
* 64-bit = u32 pair; `add64` pure-bitwise carry; `mul64`; `umulh64` (mid/full
  carry, `p0..p3`); `smulh64` (sign corrections); `_rotl64/_rotr64/_shiftl64`;
  `mulhi32` 16-bit halves. **Every piece independently verified vs a Python
  reference.**

## Still NOT done (silicon / packaging)

See `PENDING_ON_SILICON`. Most importantly the emitted `image` is **raw
concatenated bundles, not a loadable `TpuExecutableProto`**: HANDOFF §9.3/§9.4
(51-byte check byte, HBM header, `TensorCoreProgram`, PJRT template patch +
`PJRT_Executable_DeserializeAndLoad`, real-TPU `--serialize` template) remain,
and pxc operand semantics marked SILICON-VERIFY need confirmation on hardware.
