#!/usr/bin/env python3
"""Compare the OpenCL C and OpenCL-SPIR-V SHA-256 kernels.

    python3 tools/bench_opencl_spirv.py
    python3 tools/bench_opencl_spirv.py --budget 3000 --runs 3

The benchmark is the library's own fixed-challenge benchmark, with Vulkan and
Level Zero disabled so the OpenCL row is the one being measured. It runs in a
subprocess per mode because the OpenCL backend chooses its program once, when
the library is initialised.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_mode(mode: str, budget: float) -> float:
    env = dict(os.environ)
    env.update({
        "ANUBIS_OPENCL": "1",
        "ANUBIS_NO_VULKAN": "1",
        "ANUBIS_NO_LEVELZERO": "1",
        "ANUBIS_NO_CUDA": "1",
        "ANUBIS_OPENCL_SPIRV": "1" if mode == "spirv" else "0",
        "XDG_CONFIG_HOME": tempfile.mkdtemp(prefix=f"anubis-ocl-{mode}-"),
    })
    proc = subprocess.run(
        [sys.executable, str(ROOT / "anubis_solver.py"), "--benchmark", str(budget)],
        env=env, capture_output=True, text=True, check=True,
    )
    start = proc.stdout.find("{")
    report = json.loads(proc.stdout[start:])
    for item in report["backends"]:
        if item["algorithm"] != "sha256":
            continue
        for row in item["results"]:
            if row["backend"] == "opencl" and row["ok"]:
                return float(row["rate"])
    raise SystemExit(f"no OpenCL sha256 row ({mode}); stderr:\n{proc.stderr}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=float, default=3000.0, help="ms per backend")
    ap.add_argument("--runs", type=int, default=1)
    args = ap.parse_args()

    c_rates, s_rates = [], []
    for _ in range(args.runs):
        c_rates.append(run_mode("c", args.budget))
        s_rates.append(run_mode("spirv", args.budget))

    c = sum(c_rates) / len(c_rates)
    s = sum(s_rates) / len(s_rates)
    print(f"OpenCL C       {c / 1e6:8.1f} Mhash/s   ({', '.join(f'{x/1e6:.1f}' for x in c_rates)})")
    print(f"OpenCL SPIR-V  {s / 1e6:8.1f} Mhash/s   ({', '.join(f'{x/1e6:.1f}' for x in s_rates)})")
    print(f"SPIR-V / C     {s / c:8.3f}x")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
