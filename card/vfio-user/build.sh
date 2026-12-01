#!/bin/bash
# Build libvfio-user into card/vfio-user/prefix without root.
#
# The virtual PCIe device in beyond/sim/vchip_main.cpp is a vfio-user server;
# QEMU's vfio-user-pci client attaches to it.  Ubuntu ships QEMU with that
# client but not libvfio-user, so this builds the small server library.
#
#   ./card/vfio-user/build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HERE/.build}"
PREFIX="$HERE/prefix"
VERSION="${LIBVFIO_USER_VERSION:-HEAD}"

if [ -e "$PREFIX/lib/x86_64-linux-gnu/libvfio-user.so" ]; then
    echo "libvfio-user already built in $PREFIX"
    exit 0
fi

need() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
need git; need meson; need ninja; need pkg-config; need cc; need dpkg-deb

mkdir -p "$WORK/deps"

# json-c headers, without sudo: download the dev deb and unpack it locally.
if [ ! -f "$WORK/deps/usr/include/json-c/json.h" ]; then
    ( cd "$WORK" && apt-get download libjson-c-dev >/dev/null )
    dpkg-deb -x "$WORK"/libjson-c-dev_*.deb "$WORK/deps"
fi
mkdir -p "$WORK/pc"
sed -e "s|^prefix=.*|prefix=$WORK/deps/usr|" \
    -e 's|^libdir=.*|libdir='"$WORK"'/deps/usr/lib/x86_64-linux-gnu|' \
    -e 's|^includedir=.*|includedir='"$WORK"'/deps/usr/include|' \
    "$WORK/deps/usr/lib/x86_64-linux-gnu/pkgconfig/json-c.pc" > "$WORK/pc/json-c.pc"

if [ ! -d "$WORK/libvfio-user" ]; then
    git clone --depth 1 --branch "$VERSION" \
        https://github.com/nutanix/libvfio-user.git "$WORK/libvfio-user" 2>/dev/null || \
    git clone --depth 1 https://github.com/nutanix/libvfio-user.git "$WORK/libvfio-user"
fi

# Only the library is needed; the samples and tests pull in cmocka.
python3 - "$WORK/libvfio-user/meson.build" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("subdir('samples')\nsubdir('test')\n", "")
s = s.replace("cmocka_dep = dependency('cmocka', version: '>=' + cmocka_version)",
              "cmocka_dep = dependency('cmocka', required: false)")
open(p, 'w').write(s)
PY

export PKG_CONFIG_PATH="$WORK/pc"
export LIBRARY_PATH="$WORK/deps/usr/lib/x86_64-linux-gnu"
rm -rf "$WORK/libvfio-user/build"
meson setup "$WORK/libvfio-user/build" "$WORK/libvfio-user" \
    --buildtype=release --prefix="$PREFIX" >/dev/null
ninja -C "$WORK/libvfio-user/build" >/dev/null
ninja -C "$WORK/libvfio-user/build" install >/dev/null
echo "installed libvfio-user into $PREFIX"
