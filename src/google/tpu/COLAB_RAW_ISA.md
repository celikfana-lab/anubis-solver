# Run the raw-ISA HashX kernel on a Colab TPU (v5e)

Branch `colab-tpu-test` exists for this. Everything is in the repo; nothing has
to be uploaded.

## Colab cells

Pick **Runtime → Change runtime type → TPU**, then:

```python
# 1. get the code (public repo, no token needed)
!git clone -q --depth 1 -b colab-tpu-test https://github.com/celikfana-lab/anubis-solver /content/anubis-solver
%cd /content/anubis-solver/src/google/tpu
!ls *.sh isa/pf_*.py
```

```python
# 2. the run: one XLA compile, then the compiler-free load, then the raw-ISA test
%cd /content/anubis-solver/src/google/tpu
!CC=gcc sh colab_tpu_hashx.sh
```

If the log prints `libtpu version: 0.0.50`, pin the address table and re-run
(`pfisa_runtime.py` has a 0.0.50 map; the auto-detect falls back to 0.0.54 when
the wheel has no pip metadata):

```python
!CC=gcc LIBTPU_VERSION=0.0.50 sh colab_tpu_hashx.sh
```

```python
# 3. inspect the compiled body (Riegeli records, not a protobuf)
%cd /content/anubis-solver/src/google/tpu
!python3 isa/pf_riegeli.py /tmp/hashx_tmpl.bin --dump /tmp/recs
!ls -l /tmp/recs && xxd -l 64 /tmp/recs/rec1.bin
```

## What this run is, and is not

It answers **whether libtpu accepts a pxc program we authored by hand**. It does
not produce a HashX digest on silicon.

| step | expected | meaning |
|---|---|---|
| 1 | compile + serialize (~15 s) | produces the template, the only XLA compile |
| 2 | `load-run:` with a timing | **compiler-free load works** — a real result on its own |
| 3 | `no TensorCoreProgram found` | expected: no `pufferfish_tensorcore_program` (field 12) in either wheel |
| 4 | `our tensor-core bundles: 412591` | the vector kernel |
| 5 | `more bundles than the template` | expected: ~412k vs ~6k |

Measured 2026-12-04 (see `NEXT_SESSION.md`): the serialized executable is
Riegeli; its core program carries `memory_segments.initialized_data`
(295,936 B on 0.0.50, 310,784 B on 0.0.54 — both exact multiples of 512, i.e.
5,780 / 6,070 bundles in the same 512-byte-chunked HBM form `pf_program.py`
produces) and **no field 12**. So:

* the old "patch field 12 and keep the rest" plan does not apply;
* the template's body is ~6k bundles — XLA lowers the StableHLO HashX to the
  **scalar core**, while our kernel is the **vector** unit at 412k bundles.
  Wrong shape for this template. The next iteration is either a segment patch
  (`initialized_data`) or the scalar-core kernel in `ISA_PXC.md` §4.

## Send back

1. `libtpu version:` line and the `libtpu:` path
2. the `load-run:` line from step 2 (and step 5 if reached)
3. `template tensor-core bundles:` vs `our tensor-core bundles:`
4. head/tail disassembly from step 3
5. `ls -l /tmp/recs` and `xxd -l 64 /tmp/recs/rec1.bin`

## Host-side checks that already pass (no TPU)

```bash
cd src/google/tpu/isa
python3 test_hashx_pf.py     # 10 passed
python3 test_pf_loader.py    # 21 passed
```
