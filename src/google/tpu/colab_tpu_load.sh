#!/bin/sh
# Raw-ISA loader path, on a real TPU (Colab v5e).
#
#   1. compile one hashx_pjrt module and serialize it (the only compile)
#   2. load that serialized executable in a fresh process (no compile)
#   3. inspect the tensor-core program count with pf_template.py
#   4. build a straight-line vadd program of the same bundle count
#   5. patch only isa_program.pufferfish_tensorcore_program and try to load it
#
# Steps 1-2 are the practical win and should work today: the template is a
# precompiled executable, so repeated runs skip XLA. Steps 3-5 are the raw-ISA
# experiment; they report the loader's own error instead of pretending.
#
#   sh colab_tpu_load.sh
set -u
cd "$(dirname "$0")"

CC=${CC:-cc}
TMP=${TMP:-/tmp}
HX=$TMP/hashx_pjrt
TEMPLATE=${TEMPLATE:-$TMP/hashx_tmpl.bin}
PATCHED=${PATCHED:-$TMP/hashx_patched.bin}
DEMO=$TMP/pf_demo.bin
WINDOW=${WINDOW:-32768}

$CC -O2 -I. -I../../hashx -o "$HX" hashx_pjrt.c ../../hashx/hashx.c -ldl || exit 1

LIBTPU_PATH=$(python3 - <<'PY'
import glob
c = (glob.glob('/usr/local/lib/python3*/dist-packages/libtpu/libtpu.so') +
     glob.glob('/usr/local/lib/python3*/site-packages/libtpu/libtpu.so') +
     glob.glob('/usr/lib/python3*/dist-packages/libtpu/libtpu.so') +
     glob.glob('/opt/**/libtpu.so', recursive=True))
print(c[0] if c else '')
PY
)
if [ -z "$LIBTPU_PATH" ]; then
    echo "libtpu.so not found - is this a TPU runtime?" >&2
    exit 1
fi
echo "libtpu: $LIBTPU_PATH"

echo "== 1. compile + serialize (one XLA compile)"
"$HX" --lib "$LIBTPU_PATH" --window "$WINDOW" --difficulty 32 \
      --bench-hashes 1 --serialize "$TEMPLATE" 2>&1 | tail -3
if [ ! -s "$TEMPLATE" ]; then
    echo "no template written; stopping" >&2
    exit 1
fi

echo "== 2. load serialized executable in a fresh process (no compile)"
"$HX" --lib "$LIBTPU_PATH" --window "$WINDOW" --load "$TEMPLATE" 2>&1 | tail -5

echo "== 3. inspect the compiled tensor-core program"
python3 isa/pf_template.py "$TEMPLATE" 2>&1 | head -30
N=$(python3 isa/pf_template.py "$TEMPLATE" --count 2>/dev/null)
echo "tensor-core bundles: ${N:-unknown}"

if [ -z "${N:-}" ] || [ "$N" = "0" ]; then
    echo "no full TensorCoreProgram in this template (compact/split form?);"
    echo "steps 1-2 still removed the compile."
    exit 0
fi

echo "== 4. build a raw vadd program with the same bundle count"
python3 isa/pf_wire.py --vadd "$N" --out "$DEMO" || exit 1

echo "== 5. patch only field 12 and try to load"
python3 isa/pf_template.py "$TEMPLATE" --program "$DEMO" --out "$PATCHED" \
        2>&1 | tail -3 || exit 1
"$HX" --lib "$LIBTPU_PATH" --window "$WINDOW" --load "$PATCHED" 2>&1 | tail -8

cat <<'TXT'

What this proves:
  * step 2: a precompiled executable round-trips through libtpu with no XLA
    compile. That alone removes the compile from repeated solver runs.
  * step 5: whether libtpu accepts a tensor-core program we built by hand.
    A successful load-run is the first raw-ISA execution. The vadd output is
    not the template's expected output; it only proves the loader and the
    bundle path. Register allocation for a real HashX kernel is still open.
TXT
