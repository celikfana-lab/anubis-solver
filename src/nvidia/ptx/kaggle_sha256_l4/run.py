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


def ensure_ptxas():
    """Kaggle images differ: the T4 image has ptxas, the L4 one does not.

    The nvidia-cuda-nvcc wheel carries ptxas and needs no toolkit install, so
    install it only when the binary is not already on PATH.
    """
    p = shutil.which("ptxas")
    if p:
        return p
    for cand in ("/usr/local/cuda/bin/ptxas", "/usr/local/cuda-13.0/bin/ptxas",
                 "/usr/local/cuda-12.9/bin/ptxas"):
        if Path(cand).exists():
            os.environ["PATH"] = str(Path(cand).parent) + ":" + os.environ["PATH"]
            os.environ["PTXAS"] = cand
            return cand
    subprocess.run([sys.executable, "-m", "pip", "install", "-q",
                    "nvidia-cuda-nvcc-cu12"], check=False)
    import nvidia.cuda_nvcc as m
    for base in m.__path__:
        cand = os.path.join(base, "bin", "ptxas")
        if os.path.exists(cand):
            os.environ["PTXAS"] = cand
            return cand
    return None


def gpu_info():
    """(name, cc, sm_clock_mhz) without nvidia-smi; torch is in the image."""
    try:
        import torch
        if torch.cuda.is_available():
            name = torch.cuda.get_device_name(0)
            cc = ".".join(str(x) for x in torch.cuda.get_device_capability(0))
            clk = None
            try:
                clk = torch.cuda.clock_rate(0)   # MHz on current torch
            except Exception:
                pass
            return name, cc, clk
    except Exception as exc:  # noqa: BLE001
        return "", "7.5", "torch: %s" % exc
    return "", "7.5", "torch: cuda unavailable"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        if REPO.exists():
            shutil.rmtree(REPO)
        sh(["git", "clone", "--depth", "1", "-b", BRANCH, URL, str(REPO)],
           check=True)
        ptxas = ensure_ptxas()
        print("ptxas:", ptxas, flush=True)
        result["ptxas"] = ptxas
        name, cc, clk = gpu_info()
        result["gpu"] = name
        result["compute_cap"] = cc
        result["sm_clock_mhz"] = clk
        result["dev_nvidia"] = sorted(str(p) for p in Path("/dev").glob("nvidia*"))
        result["libcuda"] = sorted(str(p) for p in Path("/usr/lib").rglob("libcuda.so*"))[:4]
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
