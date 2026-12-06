#!/usr/bin/env bash
# Regenerate the Vulkan SPIR-V blobs and their embedded C headers from the
# raw assembly in src/vulkan/spvasm/.  The .spvasm files are the source of
# truth; *.comp in the same directory is the original GLSL the kernel was
# ported from and is kept for reference only.
#
#   tools/build_vulkan_spvasm.sh                 # regenerate
#   tools/build_vulkan_spvasm.sh --check         # fail if anything is stale
#   tools/build_vulkan_spvasm.sh --generate-asm  # re-run the generators first
#
# Needs spirv-as (and spirv-val for the check) from SPIRV-Tools.  Point the
# script at them with SPIRV_AS=/path/to/spirv-as SPIRV_VAL=/path/to/spirv-val,
# or have them on PATH (e.g. from a SPIRV-Tools build tree).
set -euo pipefail
cd "$(dirname "$0")/.."

SPIRV_AS="${SPIRV_AS:-spirv-as}"
SPIRV_VAL="${SPIRV_VAL:-spirv-val}"
CHECK=0
GEN=0
for arg in "$@"; do
    case "$arg" in
        --check) CHECK=1 ;;
        --generate-asm) GEN=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

if ! command -v "$SPIRV_AS" >/dev/null 2>&1; then
    echo "error: $SPIRV_AS not found; set SPIRV_AS=/path/to/spirv-as" >&2
    exit 1
fi

if [ "$GEN" = 1 ]; then
    for gen in gen_sha256 gen_meatrider gen_hashx gen_argon2id; do
        python3 "tools/spvasm/$gen.py"
    done
fi

# name:symbol
KERNELS=(
    "sha256_comp:sha256_comp_spv"
    "meatrider_comp:meatrider_comp_spv"
    "hashx:hashx_spv"
    "argon2id:argon2id_spv"
)

stale=0
for entry in "${KERNELS[@]}"; do
    name="${entry%%:*}"
    symbol="${entry##*:}"
    asm="src/vulkan/spvasm/$name.spvasm"
    spv="src/vulkan/$name.spv"
    hdr="src/vulkan/$name.spv.h"

    if [ "$CHECK" = 1 ]; then
        tmp=$(mktemp -d)
        trap 'rm -rf "$tmp"' EXIT
        "$SPIRV_AS" --target-env vulkan1.1 "$asm" -o "$tmp/$name.spv"
        if command -v "$SPIRV_VAL" >/dev/null 2>&1; then
            "$SPIRV_VAL" --target-env vulkan1.1 "$tmp/$name.spv"
        fi
        if ! cmp -s "$tmp/$name.spv" "$spv"; then
            echo "stale: $spv (regenerate from $asm)"
            stale=1
        fi
        if ! python3 tools/spvasm/embed.py --check --spv "$tmp/$name.spv" \
                --out "$hdr" --symbol "$symbol" --source "$asm"; then
            stale=1
        fi
    else
        "$SPIRV_AS" --target-env vulkan1.1 "$asm" -o "$spv"
        if command -v "$SPIRV_VAL" >/dev/null 2>&1; then
            "$SPIRV_VAL" --target-env vulkan1.1 "$spv"
        fi
        python3 tools/spvasm/embed.py --spv "$spv" --out "$hdr" \
            --symbol "$symbol" --source "$asm"
    fi
done

if [ "$CHECK" = 1 ]; then
    exit "$stale"
fi
