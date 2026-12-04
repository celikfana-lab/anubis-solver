#!/bin/sh
# Compiler-free HashX runbook, on a real TPU (Colab v5e / v2-8).
#
# This is the run that turns everything verified on the host into a silicon
# result. It deliberately stops and shows its work at the first surprise.
#
#   1. build hashx_pjrt from source
#   2. compile + serialize ONE template            (the only XLA compile)
#   3. load that template in a fresh process        (no compile)
#   4. dump + disassemble the template's tensor-core program
#   5. build our 32-vreg HashX program (`pf_build.py`)
#   6. pad it to the template's bundle count, patch field 12, load, report
#
# Steps 2-4 are the ones that must succeed first. Step 6 is the raw-ISA
# experiment: the loader may reject the program, and the patched kernel may
# not write the template's output buffer (our program has no vld/vst plumbing
# yet). Both outcomes are useful; the script prints the loader's own error
# instead of pretending.
#
#   sh colab_tpu_hashx.sh
#   DATA=<challenge hex> WINDOW=8 sh colab_tpu_hashx.sh
set -u
cd "$(dirname "$0")"
HERE=$(pwd)
PY=${PY:-python3}
CC=${CC:-cc}
TMP=${TMP:-/tmp}
HX=$TMP/hashx_pjrt
TEMPLATE=${TEMPLATE:-$TMP/hashx_tmpl.bin}
PATCHED=${PATCHED:-$TMP/hashx_patched.bin}
PROG=$TMP/hashx.program
TMPL_PROG=$TMP/tmpl_program.bin
# same default challenge as hashx_pjrt.c
DATA=${DATA:-9f3c1a7b24d5e8061c2b3a495867f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b}
WINDOW=${WINDOW:-8192}   # multiple of the 8x128 lane group
DIFFICULTY=${DIFFICULTY:-15}

echo "== 0. toolchain"
$CC -O2 -I. -I../../hashx -o "$HX" hashx_pjrt.c ../../hashx/hashx.c -ldl || exit 1
LIBTPU_PATH=$($PY - <<'PY'
import glob
c = (glob.glob('/usr/local/lib/python3*/dist-packages/libtpu/libtpu.so') +
     glob.glob('/usr/local/lib/python3*/site-packages/libtpu/libtpu.so') +
     glob.glob('/usr/lib/python3*/dist-packages/libtpu/libtpu.so') +
     glob.glob('/opt/**/libtpu.so', recursive=True))
print(c[0] if c else '')
PY
)
if [ -n "${LIBTPU:-}" ] && [ -f "$LIBTPU" ]; then
    LIBTPU_PATH=$LIBTPU
fi
if [ -z "$LIBTPU_PATH" ]; then
    LIBTPU_PATH=$($PY -c "import libtpu, os; print(os.path.join(os.path.dirname(libtpu.__file__), 'libtpu.so'))" 2>/dev/null || true)
fi
if [ -z "$LIBTPU_PATH" ]; then
    echo "libtpu.so not found - is this a TPU runtime?" >&2
    echo "Runtime -> Change runtime type -> TPU, then re-run." >&2
    exit 1
fi
export LIBTPU="$LIBTPU_PATH"
if [ -n "${LIBTPU_VERSION:-}" ]; then export LIBTPU_VERSION; fi
echo "libtpu: $LIBTPU_PATH"
$PY - <<PY
import hashlib, importlib.metadata as md, os
try:
    meta = md.version("libtpu")
except Exception:
    meta = "unknown"
v = os.environ.get("LIBTPU_VERSION") or meta
h = hashlib.sha256(open("$LIBTPU_PATH", "rb").read()).hexdigest()[:16]
print("libtpu version: %s (metadata %s)  sha256[:16]: %s" % (v, meta, h))
print("address table: %s" % v)
if v not in ("0.0.54", "unknown"):
    print("NOTE: addresses and bit layouts were recovered from 0.0.54;")
    print("      this wheel may differ. If an encoder call crashes, that is why.")
    print("      To retry the slot encoders for this wheel:")
    print("        pip install -q pyelftools && \$PY isa/pfisa_extract.py")
PY
echo "data:   $DATA (window $WINDOW, difficulty $DIFFICULTY)"

ISA_DUMP=${ISA_DUMP:-$TMP/isa_dump}
mkdir -p "$ISA_DUMP"
# --xla_jf_dump_isa_program_proto is NOT registered in libtpu 0.0.50 (the flag
# symbol exists but XLA_FLAGS rejects it, and an unknown flag aborts every
# later `hashx_pjrt` run). Opt in only on a wheel that accepts it.
if [ "${XLA_DUMP_ISA:-0}" = "1" ]; then
    export XLA_FLAGS="${XLA_FLAGS:-} --xla_jf_dump_isa_program_proto --xla_dump_to=$ISA_DUMP"
fi

echo
echo "== 1. compile + serialize (the only XLA compile)"
if [ "${SKIP_COMPILE:-0}" = "1" ] && [ -s "$TEMPLATE" ]; then
    echo "SKIP_COMPILE=1 and $TEMPLATE exists: reusing it"
else
    "$HX" --lib "$LIBTPU_PATH" --data "$DATA" --window "$WINDOW" \
          --difficulty "$DIFFICULTY" --bench-hashes 1 \
          --serialize "$TEMPLATE" 2>&1 | tail -4
fi
if [ ! -s "$TEMPLATE" ]; then
    echo "no template written; stopping" >&2
    exit 1
fi
ls -l "$TEMPLATE"

echo "-- ISA / LLO dump files produced by the compiler --"
find "$ISA_DUMP" /content -maxdepth 3 -type f -mmin -15 2>/dev/null | head -30
ls -la "$ISA_DUMP" 2>/dev/null | head -10

echo
echo "== 2. load the template in a fresh process (no compile)"
"$HX" --lib "$LIBTPU_PATH" --data "$DATA" --window "$WINDOW" \
      --difficulty "$DIFFICULTY" --load "$TEMPLATE" 2>&1 | tail -6

echo
echo "== 3. dump + disassemble the template's tensor-core program"
if ! $PY isa/pf_template.py "$TEMPLATE" --dump-program "$TMPL_PROG"; then
    echo "-- field 12 not where 0.0.54 put it; here is the container:"
    $PY isa/pf_template.py "$TEMPLATE" --diagnose
    $PY isa/pf_template.py "$TEMPLATE" 2>&1 | head -40
    touch "$TMPL_PROG"
fi
N=$( $PY isa/pf_template.py "$TEMPLATE" --count 2>/dev/null )
case "$N" in ''|*[!0-9]*) N=0 ;; esac
echo "template tensor-core bundles: ${N:-unknown}"
if [ -s "$TMPL_PROG" ]; then
    echo "-- head --"
    $PY isa/pf_disasm.py "$TMPL_PROG" --head 24 2>/dev/null
    echo "-- tail --"
    $PY isa/pf_disasm.py "$TMPL_PROG" --tail 24 2>/dev/null
    echo "-- I/O ops near the head and tail --"
    { $PY isa/pf_disasm.py "$TMPL_PROG" --head 2000
      $PY isa/pf_disasm.py "$TMPL_PROG" --tail 2000
    } 2>/dev/null | grep -E "vld|vst|vpop|vpush|setiar|sld|sst" || true
fi

echo
echo "== 4. build our 32-vreg HashX program"
$PY isa/pf_build.py --data-hex "$DATA" --out "$TMP/hashx" || exit 1
OURS=$( $PY - <<PY
import sys; sys.path.insert(0, "isa")
import pf_template
print(pf_template.count_bundles(open("$PROG","rb").read()))
PY
)
echo "our tensor-core bundles: $OURS"

if [ "${N:-0}" = "0" ] || [ -z "${N:-}" ]; then
    echo "no full field-12 program in the template (compact/split form);"
    echo "steps 1-2 still removed the compile. Sharing the dump is the next step."
    exit 0
fi
if [ "$OURS" -gt "$N" ]; then
    echo "our program has more bundles than the template ($OURS > $N)."
    echo "Cannot pad down. Need multi-slot packing or a template compiled for"
    echo "a larger body. Head/tail above is what to send back."
    exit 0
fi

echo
echo "== 5. pad to $N, patch field 12, load (raw-ISA experiment)"
$PY isa/pf_template.py "$TEMPLATE" --program "$PROG" --pad-to "$N" \
        --out "$PATCHED" || exit 1
"$HX" --lib "$LIBTPU_PATH" --data "$DATA" --window "$WINDOW" \
      --difficulty "$DIFFICULTY" --load "$PATCHED" 2>&1 | tail -12

cat <<'TXT'

What to send back:
  * the "load-run" line from step 2 (control) and step 5 (patched);
  * the head/tail disassembly printed in step 3;
  * whether the patched load ran, and the loader's error if it did not.

If the patched run prints all zeros, the program executed but did not write
the template's output buffer: the next step is to lift the template's vld/vst
plumbing into our program (visible in the step-3 disassembly).
TXT
