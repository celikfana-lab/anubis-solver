#!/bin/bash
# vchip_qemu_test.sh — boot a real kernel, bind the driver to the Verilator
# vfio-user card, and run SHA-256 / Argon2id / HashX jobs through BAR0.
#
# No root: the guest kernel is unpacked from the distribution's
# linux-image package, the initramfs is built in userspace, and QEMU runs
# unprivileged.
#
#   ./card/tools/vchip_qemu_test.sh
#   VCHIP=/path/to/vchip ./card/tools/vchip_qemu_test.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CARD="$(dirname "$HERE")"
REPO="$(dirname "$CARD")"
WORK="${WORK:-$CARD/test}"
KVER="${KVER:-$(uname -r)}"
VMLINUX="${VMLINUX:-$WORK/kernel/boot/vmlinuz-$KVER}"
SOCK="${SOCK:-$WORK/anubis.sock}"
LOG="$WORK/qemu.log"
VCHIP="${VCHIP:-$REPO/beyond/build/obj_vchip/vchip}"
BUSYBOX="${BUSYBOX:-/bin/busybox}"

say() { printf '\n=== %s\n' "$*"; }
die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }

[ -x "$BUSYBOX" ] || die "missing $BUSYBOX"
[ -x "$VCHIP" ] || die "missing $VCHIP (run: make -C beyond vchip VERILATOR=/path/to/verilator/bin/verilator)"
if [ ! -f "$REPO/beyond/vectors/hx_prog0.txt" ]; then
    make -C "$REPO/beyond" -s hx-program
fi
if [ ! -r "$VMLINUX" ]; then
    VMLINUX="$("$CARD/test/get_kernel.sh" "$KVER")"
fi
[ -r "$VMLINUX" ] || die "missing readable $VMLINUX"

say "1/5 build driver and SDK"
make -s -C "/lib/modules/$KVER/build" M="$CARD/linux" modules >/dev/null
make -C "$CARD/sdk" -s >/dev/null
[ -f "$CARD/linux/beyond-anubis-solver.ko" ] || die "module build"
[ -f "$REPO/libanubis_solver.so" ] || die "missing $REPO/libanubis_solver.so (run: make)"
make -C "$CARD/sdk" -s so_card_test >/dev/null

say "2/5 build initramfs"
IRD="$WORK/initrd"
rm -rf "$IRD"
mkdir -p "$IRD"/{bin,proc,sys,dev,tmp}
cp "$BUSYBOX" "$IRD/bin/"
for a in sh mount insmod poweroff dmesg echo grep cat sleep uname; do
    ln -sf busybox "$IRD/bin/$a"
done
cp "$CARD/linux/beyond-anubis-solver.ko" "$IRD/"
cp "$CARD/sdk/anubis-chipctl" "$IRD/"
cp "$REPO/beyond/vectors/hx_prog0.txt" "$IRD/"
cp "$REPO/libanubis_solver.so" "$IRD/"
cp "$CARD/sdk/so_card_test" "$IRD/"
mkdir -p "$IRD/lib" "$IRD/lib64"
for f in $(ldd "$REPO/libanubis_solver.so" "$CARD/sdk/so_card_test" 2>/dev/null |
           awk '/=> \// {print $3} /^\t\// {print $1}'); do
    case "$f" in
        */ld-linux*) cp -L "$f" "$IRD/lib64/" ;;
        *)           cp -L "$f" "$IRD/lib/" ;;
    esac
done
cat > "$IRD/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev
echo "VM: PCI enumeration"
for d in /sys/bus/pci/devices/*; do
    echo "  $(basename $d) vendor=$(cat $d/vendor) device=$(cat $d/device) class=$(cat $d/class)"
done
echo "VM: loading driver"
insmod /beyond-anubis-solver.ko
sleep 1
dmesg | grep -i anubis
echo "VM: chipctl selftest"
/anubis-chipctl selftest
echo "VM: sha challenge"
/anubis-chipctl sha "hello anubis" 0x0123456789abcdef 0
echo "VM: argon2id password"
/anubis-chipctl argon2 password 1 0
echo "VM: hashx program 0 (the chip runs uploaded code)"
/anubis-chipctl hashx /hx_prog0.txt 0 0
echo "VM: crowdsec PoW (salt || base36(nonce))"
/anubis-chipctl crowdsec deadbeefcafebabe0011223344556677 12 0 100000
echo "VM: libanubis_solver.so card client"
LD_LIBRARY_PATH=/:/lib /so_card_test
echo "VM: so card exit=$?"
echo "VM: done"
poweroff -f
INIT
chmod +x "$IRD/init"
( cd "$IRD" && find . | cpio -o -H newc 2>/dev/null | gzip -9 ) > "$WORK/initrd.cpio.gz"

say "3/5 start the RTL vfio-user device"
rm -f "$SOCK" "$LOG"
"$VCHIP" --socket "$SOCK" --slice 5000 > "$WORK/vchip.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
for i in $(seq 1 200); do [ -S "$SOCK" ] && break; sleep 0.05; done
[ -S "$SOCK" ] || { cat "$WORK/vchip.log"; die "vchip did not create $SOCK"; }
echo "  vchip pid=$SRV socket=$SOCK"

say "4/5 boot the VM with the vfio-user card"
ACCEL=""
if [ -w /dev/kvm ]; then
    ACCEL="-enable-kvm -cpu host"
fi
timeout 120 qemu-system-x86_64 $ACCEL \
    -m 512 -smp 1 -no-reboot \
    -object memory-backend-memfd,id=mem,size=512M,share=on \
    -machine q35,memory-backend=mem \
    -kernel "$VMLINUX" -initrd "$WORK/initrd.cpio.gz" \
    -append "console=ttyS0 rdinit=/init loglevel=7" \
    -nographic \
    -device "{\"driver\":\"vfio-user-pci\",\"socket\":{\"type\":\"unix\",\"path\":\"$SOCK\"}}" \
    > "$LOG" 2>&1 || true

kill $SRV 2>/dev/null || true
trap - EXIT

say "5/5 console"
grep -E "VM:|anubis|ANUBIS|RESULT:|status|tag|hit|lz|nonce|hashes" "$LOG" | sed 's/^/  /'

say "verify"
fail=0
check() {
    if grep -q "$1" "$LOG"; then echo "  ok: $2"; else echo "  MISSING: $2"; fail=1; fi
}
check "vendor=0x1b36" "QEMU guest enumerated the virtual PCI vendor"
check "device=0x0a0b" "QEMU guest enumerated the virtual PCI device"
check "anubis: /dev/anubis_pci ready" "driver created /dev/anubis_pci"
check "RESULT: PASS" "driver/RTL SHA-256 self-test"
check "2793cb961005ddab986fb8cc103078be7e6ef02acd26623c1a9b601fd0962c44" \
      "SHA-256 tag matches hashlib"
check "4840377d7116bcd5917146b6adada7a195f6c84b3e52856a50f7b1bf25629669" \
      "Argon2id tag matches the reference"
check "365720544aec6e042e293b754024fa925c2b4c1d1c12f4933f5348202fa39de3" \
      "HashX program tag matches the C reference"
check "0003039cf61c52de39921461b7f497b81e687899f7e3d08cc7c091454626f17b" \
      "CrowdSec PoW tag matches the JS worker"
check "nonce    0000000000004e68" \
      "CrowdSec nonce 20072 matches the JS worker"
check "CARD available=1" \
      "libanubis_solver.so opened /dev/anubis_pci"
check "CARD sha rc=0 match=1" \
      "libanubis_solver.so ran a SHA job through BAR0"
check "CARD PASS" \
      "libanubis_solver.so card client ran the PoW"

if [ "$fail" = 0 ]; then
    echo "RESULT: PASS — QEMU PCIe -> vfio-user -> Verilator RTL -> guest driver"
    exit 0
else
    echo "RESULT: FAIL (see $LOG and $WORK/vchip.log)"
    exit 1
fi
