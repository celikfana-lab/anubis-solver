# SHA-256 PTX on Kaggle's 2x Tesla T4, with a capability probe.
#
#   kaggle kernels push -p src/nvidia/ptx/kaggle_sha256_t4
#
# The benchmark is the checked-in sha256_opt kernel, built for sm_75 and run
# through ptx_loader.c, exactly as SPEED.md's 2.75 GH/s figure was taken. The
# probe records what a Kaggle container can do to the host kernel, so there is
# evidence for why nvdriver.ko cannot be loaded here.
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

OUT = Path("/kaggle/working")
REPO = OUT / "anubis-solver"
BRANCH = "ptx-hashx-jit"
URL = "https://gitlab.com/celikfana/anubis-solver.git"
PTX = REPO / "src" / "nvidia" / "ptx"


def sh(cmd, cwd=None, timeout=1800, check=False):
    print("$", " ".join(cmd) if isinstance(cmd, list) else cmd, flush=True)
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), cwd=cwd,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("(timed out)", flush=True)
        return None
    out = (r.stdout or "") + (r.stderr or "")
    print(out[-5000:], flush=True)
    if check and r.returncode != 0:
        raise RuntimeError("failed: %s" % (cmd,))
    return r


def module_probe():
    """Can this container load a kernel module? Record the facts, not a guess."""
    p = {}
    p["uid"] = os.geteuid()
    p["kernel"] = os.uname().release
    status = Path("/proc/self/status").read_text()
    cap = int(re.search(r"CapEff:\s*([0-9a-f]+)", status).group(1), 16)
    p["capeff"] = "0x%x" % cap
    p["cap_sys_module"] = bool(cap & (1 << 12))       # CAP_SYS_MODULE
    p["modules_disabled"] = Path("/proc/sys/kernel/modules_disabled").read_text().strip() \
        if Path("/proc/sys/kernel/modules_disabled").exists() else "?"
    p["lib_modules"] = sorted(os.listdir("/lib/modules")) \
        if os.path.isdir("/lib/modules") else None
    kbuild = "/lib/modules/%s/build" % os.uname().release
    p["kbuild_exists"] = os.path.isdir(kbuild)
    r = sh("ls -la /sys/bus/pci/drivers/nvidia 2>&1 | head -8")
    p["nvidia_driver_sysfs"] = (r.stdout or "")[:800] if r else ""
    r = sh("lsmod | grep -i nvidia || true")
    p["lsmod"] = (r.stdout or "")[:800] if r else ""
    # A load attempt is harmless only if there is a module to load. There is
    # no nvidia_rs.ko in the image, so use modprobe's own refusal as the probe.
    r = sh("modprobe nvidia_rs 2>&1 || true")
    p["modprobe"] = (r.stdout or "").strip()[:800] if r else ""
    return p


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        print("STAGE: clone", flush=True)
        if REPO.exists():
            shutil.rmtree(REPO)
        sh(["git", "clone", "--depth", "1", "-b", BRANCH, URL, str(REPO)],
           check=True)
        sh("nvidia-smi -L", check=False)
        sh("nvidia-smi --query-gpu=name,compute_cap,clocks.sm,clocks.max.sm "
           "--format=csv,noheader", check=False)
        print("STAGE: module probe", flush=True)
        result["module_probe"] = module_probe()
        print("STAGE: correctness", flush=True)
        r = sh([sys.executable, "test_ptx.py"], cwd=PTX)
        result["correctness_rc"] = r.returncode if r else None
        print("STAGE: benchmark", flush=True)
        r = sh([sys.executable, "kaggle_bench_ptx.py", "sm_75", "2", "1", "512"],
               cwd=PTX)
        text = ((r.stdout or "") + (r.stderr or "")) if r else ""
        result["bench_rc"] = r.returncode if r else None
        result["bench_output"] = text[-8000:]
        rates = [float(x) for x in
                 re.findall(r"kernel\s+([0-9.]+)\s+MH/s", text)]
        wall = [float(x) for x in
                re.findall(r"wall\s+([0-9.]+)\s+MH/s", text)]
        result["kernel_ghs"] = [x / 1000.0 for x in rates]
        result["wall_ghs"] = [x / 1000.0 for x in wall]
        if rates:
            result["kernel_ghs_best"] = max(rates) / 1000.0
        result["speed_md_ghs"] = 2.75
        print("STAGE: done", flush=True)
    except Exception as exc:  # noqa: BLE001 - the log is the evidence
        result["error"] = "%s: %s" % (type(exc).__name__, exc)

    result["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (OUT / "result.json").write_text(json.dumps(result, indent=1))
    print("WROTE", OUT / "result.json")


if __name__ == "__main__":
    main()
