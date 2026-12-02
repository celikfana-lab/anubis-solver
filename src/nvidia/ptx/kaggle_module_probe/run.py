# Is a Kaggle kernel able to load a kernel module at all?
#
# A CPU kernel so it starts without waiting for a T4. It records the effective
# capability set (CAP_SYS_MODULE is bit 12), whether the running host kernel
# has build headers in the container, whether modules are disabled, and what
# the container can see of the host's NVIDIA driver binding.
import json
import os
import re
import subprocess
import time
from pathlib import Path

OUT = Path("/kaggle/working")


def sh(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=30)
        return ((r.stdout or "") + (r.stderr or ""))[:2000]
    except Exception as exc:  # noqa: BLE001
        return "error: %s" % exc


def main():
    R = {"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    R["uid"] = os.geteuid()
    R["uname"] = os.uname().release
    R["status_cap"] = [ln.strip() for ln in
                       Path("/proc/self/status").read_text().splitlines()
                       if ln.startswith(("CapEff", "CapBnd", "NoNewPrivs"))]
    cap = int(re.search(r"CapEff:\s*([0-9a-f]+)",
                        Path("/proc/self/status").read_text()).group(1), 16)
    R["cap_sys_module"] = bool(cap & (1 << 12))
    R["cap_sys_admin"] = bool(cap & (1 << 21))
    R["modules_disabled"] = Path("/proc/sys/kernel/modules_disabled").read_text().strip()
    R["lib_modules"] = sorted(os.listdir("/lib/modules")) if os.path.isdir("/lib/modules") else None
    R["kbuild"] = os.path.isdir("/lib/modules/%s/build" % os.uname().release)
    R["capsh"] = sh("capsh --print 2>&1 | head -12")
    R["lsmod_nvidia"] = sh("lsmod | grep -i nvidia")
    R["nvidia_bind"] = sh("ls -la /sys/bus/pci/drivers/nvidia 2>&1 | head -8")
    R["modprobe"] = sh("modprobe nvidia_rs 2>&1")
    R["insmod_fake"] = sh("insmod /tmp/does-not-exist.ko 2>&1")
    R["verdict"] = (
        "cannot load modules" if not R["cap_sys_module"] or R["modules_disabled"] == "1"
        else "CAP_SYS_MODULE present; a build against the host kernel and a "
             "free PCI device would still be required")
    (OUT / "result.json").write_text(json.dumps(R, indent=1))
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
