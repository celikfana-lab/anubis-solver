#!/usr/bin/env bash
# Regenerate src/opencl/sha256_pow.spv and its embedded C header.
#
# Needs clang with the SPIR-V target, llvm-spirv (SPIRV-LLVM-Translator),
# spirv-val from SPIRV-Tools, and a Python 3. Override the tool paths with
# CLANG, LLVM_SPIRV and SPIRV_VAL.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CLANG="${CLANG:-clang}"
LLVM_SPIRV="${LLVM_SPIRV:-$(command -v llvm-spirv || command -v llvm-spirv-20 || true)}"
SPIRV_VAL="${SPIRV_VAL:-$(command -v spirv-val || true)}"
if [ -z "$LLVM_SPIRV" ] || [ -z "$SPIRV_VAL" ]; then
    echo "error: need llvm-spirv and spirv-val (set LLVM_SPIRV / SPIRV_VAL)" >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$CLANG" -cl-std=CL2.0 -target spir64-unknown-unknown -O3 \
    -Xclang -finclude-default-header -c src/opencl/sha256_pow.cl \
    -emit-llvm -o "$tmp/sha256_pow.bc"
"$LLVM_SPIRV" "$tmp/sha256_pow.bc" -o src/opencl/sha256_pow.spv \
    --spirv-max-version=1.2
"$SPIRV_VAL" --target-env opencl2.1 src/opencl/sha256_pow.spv

python3 - <<'PY'
from pathlib import Path
b = Path("src/opencl/sha256_pow.spv").read_bytes()
lines = ["    " + ", ".join(f"0x{x:02x}" for x in b[i:i+12]) + ","
         for i in range(0, len(b), 12)]
Path("src/opencl/sha256_pow_spirv.h").write_text(
    "/* Generated from sha256_pow.cl by tools/build_opencl_spirv.sh.\n"
    " * OpenCL SPIR-V (clCreateProgramWithIL / cl_khr_il_program), not Vulkan. */\n"
    "#ifndef ANUBIS_OPENCL_SHA256_SPIRV_H\n#define ANUBIS_OPENCL_SHA256_SPIRV_H\n"
    "static const unsigned char ocl_sha256_spirv[] = {\n"
    + "\n".join(lines) + "\n};\n"
    "static const unsigned long ocl_sha256_spirv_len = sizeof(ocl_sha256_spirv);\n"
    "#endif\n")
print(f"embedded {len(b)} bytes")
PY
