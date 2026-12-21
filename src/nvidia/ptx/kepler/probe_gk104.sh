#!/bin/sh
# Read-only Kepler bring-up probe. Run this ON the GTX 770 box; it changes
# nothing (no modprobe, no install, no writes outside /tmp).
#
#   sh probe_gk104.sh | tee /tmp/gk104.txt
#
# Paste /tmp/gk104.txt back. Everything below is a fact we need before
# choosing the driver + toolkit pair.
set -u

say() { printf '\n=== %s ===\n' "$1"; }

say "kernel"
uname -a

say "gpu"
if command -v nvidia-smi >/dev/null 2>&1; then
    nvidia-smi || echo "nvidia-smi present but failed (no driver?)"
else
    echo "nvidia-smi: not installed"
fi

say "pci ids"
lspci -nn | grep -iE 'vga|3d|display' || true

say "nvidia kernel modules"
lsmod | grep -iE 'nvidia|nouveau' || echo "(none loaded)"

say "driver version"
cat /proc/driver/nvidia/version 2>/dev/null || echo "(no /proc/driver/nvidia)"

say "compute capability (from driver, if present)"
ls /dev/nvidia* 2>/dev/null || echo "(no /dev/nvidia*)"

say "vulkan / opencl presence (does not prove anything about CUDA)"
command -v vulkaninfo >/dev/null 2>&1 && vulkaninfo --summary 2>/dev/null | head -20
command -v clinfo >/dev/null 2>&1 && clinfo 2>/dev/null | grep -iE 'device name|version' | head -6

say "toolchains"
for t in nvcc ptxas cuobjdump nvdisasm; do
    if command -v "$t" >/dev/null 2>&1; then
        printf '%s: %s\n' "$t" "$(command -v "$t")"
        case "$t" in
            ptxas|nvcc) "$t" --version 2>/dev/null | tail -2 ;;
            cuobjdump|nvdisasm) "$t" --version 2>/dev/null | tail -2 ;;
        esac
    else
        printf '%s: not found\n' "$t"
    fi
done
for c in /usr/local/cuda*; do [ -d "$c" ] && echo "cuda dir: $c"; done

say "kernel headers"
ls -d /lib/modules/"$(uname -r)"/build 2>/dev/null || echo "(no build dir)"

say "secure boot"
mokutil --sb-state 2>/dev/null || echo "(mokutil absent)"

say "distro"
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"
