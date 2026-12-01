#!/bin/bash
# Fetch a readable copy of the running kernel for the QEMU test.
# /boot/vmlinuz-* is root-only on Ubuntu, but the linux-image .deb is public.
# No root needed: download the deb and unpack it here.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KVER="${1:-$(uname -r)}"
OUT="$HERE/kernel/boot/vmlinuz-$KVER"

if [ -r "$OUT" ]; then
    echo "$OUT"
    exit 0
fi
mkdir -p "$HERE/kernel"
cd "$HERE"
apt-get download "linux-image-$KVER" >/dev/null
dpkg-deb -x linux-image-"$KVER"_*.deb kernel
[ -r "$OUT" ] || { echo "no $OUT in package" >&2; exit 1; }
echo "$OUT"
