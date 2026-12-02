# SHA-256 PTX on whatever NVIDIA GPU Kaggle hands out (L4 fallback).
#
# The point of this job is to get a same-day measurement while the 2x T4 pool
# is backed up. It compiles for the device's compute capability, reports the
# SM clock, and prints the same kernel-only GH/s that SPEED.md uses. On a T4
# those numbers are directly comparable to 2.75 GH/s at 1470 MHz.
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
        return None
    out = (r.stdout or "") + (r.stderr or "")
    print(out[-6000:], flush=True)
    if check and r.returncode != 0:
        raise RuntimeError("failed: %s" % (cmd,))
    return r


def arch_for(cc):
    return "sm_" + cc.replace(".", "")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        if REPO.exists():
            shutil.rmtree(REPO)
        sh(["git", "clone", "--depth", "1", "-b", BRANCH, URL, str(REPO)],
           check=True)
        r = sh("nvidia-smi --query-gpu=name,compute_cap,clocks.sm,clocks.max.sm "
               "--format=csv,noheader")
        result["gpu"] = (r.stdout or "").strip() if r else ""
        cc = "7.5"
        m = re.search(r",\s*(\d+\.\d+)\s*,", result["gpu"])
        if m:
            cc = m.group(1)
        arch = arch_for(cc)
        result["arch"] = arch
        r = sh([sys.executable, "test_ptx.py"], cwd=PTX)
        result["correctness_rc"] = r.returncode if r else None
        r = sh([sys.executable, "kaggle_bench_ptx.py", arch, "2", "1", "512"],
               cwd=PTX)
        text = ((r.stdout or "") + (r.stderr or "")) if r else ""
        result["bench_rc"] = r.returncode if r else None
        result["bench_output"] = text[-9000:]
        rates = [float(x) for x in re.findall(r"kernel\s+([0-9.]+)\s+MH/s", text)]
        result["kernel_ghs"] = [x / 1000.0 for x in rates]
        if rates:
            result["kernel_ghs_best"] = max(rates) / 1000.0
    except Exception as exc:  # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, exc)

    result["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (OUT / "result.json").write_text(json.dumps(result, indent=1))
    print("WROTE", OUT / "result.json")


if __name__ == "__main__":
    main()
