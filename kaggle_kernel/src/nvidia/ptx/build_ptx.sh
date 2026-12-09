#!/bin/bash
# Build PTX kernels to cubin using ptxas
# Usage: ./build_ptx.sh [sm_75|sm_80|sm_86|sm_90] [ILP=1|2|4]

set -e

PTXAS="${PTXAS:-ptxas}"
CPP="${CPP:-cpp}"
ARCH="${1:-sm_75}"
ILP="${2:-2}"

SRC_DIR="$(dirname "$0")"
OUT_DIR="$SRC_DIR/cubin"
mkdir -p "$OUT_DIR"

echo "Building PTX for $ARCH (ILP=$ILP) using $PTXAS"

# Compile original kernel
echo "Compiling sha256_pow.ptx..."
$PTXAS -arch="$ARCH" -o "$OUT_DIR/sha256_pow.cubin" "$SRC_DIR/sha256_pow.ptx"

# Compile optimized kernel with ILP (use cpp for #define ILP)
echo "Compiling sha256_opt.ptx (ILP=$ILP)..."
$CPP -DILP="$ILP" -P "$SRC_DIR/sha256_opt.ptx" | $PTXAS -arch="$ARCH" -o "$OUT_DIR/sha256_opt_ilp${ILP}.cubin" -

echo "Done. Cubins in $OUT_DIR:"
ls -la "$OUT_DIR/"

# Optionally disassemble to verify
if command -v nvdisasm &> /dev/null; then
    echo ""
    echo "Disassembling sha256_opt_ilp${ILP}.cubin (first 50 lines):"
    nvdisasm -c "$OUT_DIR/sha256_opt_ilp${ILP}.cubin" | head -50
fi