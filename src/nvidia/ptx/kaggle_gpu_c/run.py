#!/usr/bin/env python3
"""Anubis PTX tier, in C, on a Kaggle 2x T4.

The PTX kernels and the HashX JIT generator now live inside
libanubis_solver.so; this job only extracts the source bundle, builds it with
CUDA off (so the PTX tier is the NVIDIA path being measured), and runs
build/bench_ptx, which is the C port of the ctypes benchmark drivers.

Everything measured here runs in C. Python extracts the tree and writes the
result JSON; it is not in the timed path.
"""

import glob
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

OUT = Path("/kaggle/working")
HERE = Path(__file__).resolve().parent
REPO = OUT / "anubis-ptx-c"
RESULT = {"stage": "start", "started": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                     time.gmtime())}


def stage(name, **kw):
    RESULT.update({"stage": name, **kw})
    (OUT / "status.json").write_text(json.dumps(RESULT))
    print("STAGE %s %s" % (name, json.dumps(kw)), flush=True)


def sh(cmd, cwd=None, timeout=2400):
    print("$", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), cwd=cwd,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        class R:
            returncode = 124
            stdout = ""
            stderr = "timeout after %ss" % timeout
        return R()
    out = (r.stdout or "") + (r.stderr or "")
    print(out[-8000:], flush=True)
    return r


def main():
    stage("extract")
    if REPO.exists():
        shutil.rmtree(REPO)
    REPO.mkdir(parents=True)
    bundle = HERE / "src.tar.gz"
    if not bundle.exists():
        print("missing src.tar.gz beside run.py", file=sys.stderr)
        RESULT["error"] = "src.tar.gz missing"
        return 1
    r = sh(["tar", "xzf", str(bundle), "-C", str(REPO)])
    if r.returncode != 0:
        RESULT["error"] = "tar failed"
        return 1

    r = sh("nvidia-smi -L", cwd=str(REPO))
    RESULT["nvidia_smi"] = ((r.stdout or "") + (r.stderr or "")).strip()
    r = sh("lscpu | grep -E 'Model name|^CPU\\(s\\)' || true", cwd=str(REPO))
    RESULT["cpu"] = ((r.stdout or "") + (r.stderr or "")).strip()

    stage("build")
    flags = "CUDA=0 VULKAN=0 OPENCL=0 L0=0 TPU=0 FETCH=0 QUICKJS=0"
    r = sh("make -j$(nproc) " + flags, cwd=str(REPO))
    RESULT["build_rc"] = r.returncode
    if r.returncode != 0:
        RESULT["error"] = "library build failed"
        (OUT / "result.json").write_text(json.dumps(RESULT, indent=2))
        return 1

    r = sh("make bench-ptx " + flags, cwd=str(REPO))
    RESULT["bench_build_rc"] = r.returncode
    if r.returncode != 0:
        RESULT["error"] = "bench build failed"
        (OUT / "result.json").write_text(json.dumps(RESULT, indent=2))
        return 1

    stage("run")
    r = sh("./build/bench_ptx --reps 3 --out %s" %
           (OUT / "bench_ptx.json"), cwd=str(REPO), timeout=1800)
    RESULT["run_rc"] = r.returncode

    bench = OUT / "bench_ptx.json"
    if bench.exists():
        try:
            RESULT["bench"] = json.loads(bench.read_text())
        except Exception as exc:
            RESULT["bench_parse_error"] = str(exc)
    else:
        RESULT["error"] = "bench_ptx wrote no JSON"

    RESULT["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (OUT / "result.json").write_text(json.dumps(RESULT, indent=2))
    print("== result.json ==", flush=True)
    print(json.dumps(RESULT, indent=2), flush=True)
    return 0 if r.returncode == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
