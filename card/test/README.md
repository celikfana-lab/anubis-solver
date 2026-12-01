# card/test — artifacts for the real-RTL PCIe test

Generated here (all git-ignored):

```
linux-image-<ver>.deb     downloaded by get_kernel.sh
kernel/boot/vmlinuz-<ver> readable copy for QEMU -kernel
initrd/                   initramfs staging
initrd.cpio.gz            what QEMU boots
qemu.log                  serial console
vchip.log                 vfio-user server log
anubis.sock               the vfio-user Unix socket
```

`get_kernel.sh` exists because `/boot/vmlinuz-$(uname -r)` is root-only on
Ubuntu; the distribution package is public, so the test can unpack a matching
kernel without sudo.

Run the test from the repository root:

```bash
make -C beyond vchip VERILATOR=/path/to/verilator/bin/verilator
./card/tools/vchip_qemu_test.sh
```

Expected:

```
  ok: driver created /dev/anubis_pci
  ok: driver/RTL SHA-256 self-test
  ok: SHA-256 tag matches hashlib
  ok: Argon2id tag matches the reference
  ok: HashX program tag matches the C reference
  ok: CrowdSec PoW tag matches the JS worker
  ok: CrowdSec nonce 20072 matches the JS worker
  ok: libanubis_solver.so opened /dev/anubis_pci
  ok: libanubis_solver.so ran a SHA job through BAR0
  ok: libanubis_solver.so card client ran the PoW
RESULT: PASS — QEMU PCIe -> vfio-user -> Verilator RTL -> guest driver
```
