# The v5e executable body is a compact program, not pxc bundles

**Status 2026-12-07, from a live Colab v5e1 (libtpu 0.0.50).** This closes the
"patch field 12" question with bytes: the body XLA ships is a **64-byte record
array**, and both of libtpu's own bundle decoders reject it.

## What the template contains (measured, not inferred)

`hashx_pjrt --serialize` → 6,930,130 B Riegeli, 7 records. Record 1
(`DeepseaExecutableProto`) nests:

```
1  message(296140)
   1  message(296140)
      2  varint 1
      3  bytes(32)              # hash / fingerprint
      5  message(80)  -> 1: message(78) = TpuSequencerProgramProto (fingerprint only)
      8  message(295988)        # core program
         1  varint 1
         2  bytes(10) = 08 01 10 01 1a 04 10 80 88 12   # segment descriptor, size 295936
         3  bytes(295936)       # <-- initialized_data / the code body
         4  bytes(32)           # hash
      12 message(28)
```

* `initialized_data` = **295,936 B = 64 x 4,624** exactly.
* Not 51-byte bundles: `295936 / 51 = 5802.67` (not integer).
* Periodicity: byte equality at lag 64 is **0.726**, at lag 51 it is 0.320
  (= random). It is a 64-byte record array.
* 4,624 records, **4,420 distinct** (so real code, not a pattern); the most
  common record repeats 171 times.
* **Byte 63 is 0x55 in all 4,624 records**; byte 62 is 0x78 in 4,390 of them;
  bytes 0..20 are near-constant. Layout looks like `{ bundle 51 B | aux 13 B }`
  with a fixed trailer, i.e. `TensorCoreBundleCompact`.

That also matches `xla::CompactProgram<TensorCoreBundleCompact>` and the
`CompactBundleProto { bundle_bytes, auxiliary_bytes }` schema, and the flag
`--xla_tpu_emit_isa_as_compact` that exists in libtpu 0.0.54.

## It is rejected by both decoders

| call | on our HBM image | on `initialized_data` |
|---|---|---|
| `tpu::DecodeProgram<TensorCoreProgram>` | OK | `code=1 First check byte is invalid!` |
| `DecoderPfTensorCore::DecodeProgramForDma` | OK (sret byte0 = 1) | error, at every offset 0..1023 |
| `tpu::DecodeBundleBytes<DecoderPfTensorCore>` | OK | error |

So `initialized_data` is **not** the HBM image `EncodeProgramForHbmInternal`
produces, and `DecodeProgramForDma` really does expect the HBM layout: it
iterates `5 * ((len >> 8) & ~1)` = 5,780 bundles for this length, i.e. 10
bundles per 512 B.

## Flags do not help

Tried on **both** wheels, in a fresh process:

```
XLA_FLAGS=--xla_tpu_emit_isa_as_compact=false   -> Unknown flag in XLA_FLAGS
XLA_FLAGS=--xla_jf_dump_isa_program_proto       -> Unknown flag in XLA_FLAGS
```

Both symbols exist in libtpu 0.0.54 (`FLAGS_xla_tpu_emit_isa_as_compact`,
`FLAGS_xla_jf_dump_isa_program_proto`) but neither is registered with XLA's
`parse_flags_from_env`, so they cannot be set that way. `libtpu 0.0.54`
installs and runs side-by-side on Colab (`pip install --target /content/libtpu54
libtpu==0.0.54`) — the load path works, only these flags are unavailable.

## Why it matters

`pufferfish_tensorcore_program` **is** field 12 of `IsaProgramProto` (confirmed
from the embedded descriptor of `platforms/xla/service/jellyfish/isa_program.proto`),
alongside `3 loadable_segments`, `9 program_fingerprint`, `42 program_name`.
But this executable does not use `IsaProgramProto`; it uses the
`DeepseaExecutableProto` / `TpuCoreProgramProto` path with a compact body.

Consequences:

1. `pf_template.py --program` cannot work against this template — there is no
   field 12 to replace.
2. Our vector HashX kernel is 412,960 bundles; the template body is 4,624.
   Even with the container solved, it does not fit.
3. To run hand-written pxc bundles on v5e, one of these has to happen:
   * **decode/encode the compact 64-byte record** (learn the bit permutation
     against libtpu's own compact converter), or
   * **make XLA emit `IsaProgramProto` field 12** so `pf_template` applies as
     originally designed, or
   * **shrink the kernel to ~4,624 bundles** — the scalar-core HashX
     (`ISA_PXC.md` §4), which is the shape the compiler itself picked.

## Reproduce

```bash
# on the VM, once
python3 isa/pf_riegeli.py /tmp/hashx_tmpl.bin --dump /tmp/recs

# locally
python3 - <<'PY'
d = open('recs/rec1.bin','rb').read()
# field 1 -> 1 -> 8 -> 3 is initialized_data
PY
```
