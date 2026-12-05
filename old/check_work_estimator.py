#!/usr/bin/env python3
"""How good is `winning nonce + 1` as the work done?

The old solver prints the exact candidate count summed across lanes when
FB_DEBUG is set ([anubis] threads=N candidates=M nonce=K lane=L). At one
thread M == nonce+1 exactly. At more threads the lanes stop as soon as one
lane hits, so a lagging lane has hashed less than nonce+1; this script
measures that drift and writes results/work-estimator-check.json.

    ./check_work_estimator.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE / "bench_old"
OUT = HERE / "results" / "work-estimator-check.json"


def run(alg: str, difficulty: int, threads: int, reps: int) -> dict:
    env = dict(os.environ, FB_DEBUG="1")
    cmd = ["taskset", "-c", "0-7", str(OLD), alg, str(difficulty), str(reps), str(threads)]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    rec = json.loads(p.stdout.strip().splitlines()[-1])
    candidates = [int(m) for m in re.findall(r"candidates=(\d+)", p.stderr)]
    nonces = [n for _, n in rec["samples"]]
    if len(candidates) != len(nonces):
        raise RuntimeError(f"{threads} threads: {len(candidates)} counters, {len(nonces)} solves")
    errors = [100.0 * (c - (n + 1)) / (n + 1) for c, n in zip(candidates, nonces)]
    return {
        "algorithm": alg,
        "difficulty": difficulty,
        "threads": threads,
        "reps": reps,
        "nonce_plus_one": nonces[0] + 1,
        "candidates_min": min(candidates),
        "candidates_median": sorted(candidates)[len(candidates) // 2],
        "candidates_max": max(candidates),
        "error_pct_min": min(errors),
        "error_pct_max": max(errors),
        "error_pct_median": sorted(errors)[len(errors) // 2],
        "note": "error is (exact candidates - (nonce+1)) / (nonce+1)",
    }


def main() -> int:
    rows = [run("fast", 5, t, 15) for t in (1, 4, 8)]
    print(f"{'threads':>7} {'nonce+1':>10} {'cand min':>10} {'cand med':>10} "
          f"{'cand max':>10} {'err min':>8} {'err med':>8} {'err max':>8}")
    for r in rows:
        print(f"{r['threads']:>7} {r['nonce_plus_one']:>10,} {r['candidates_min']:>10,} "
              f"{r['candidates_median']:>10,} {r['candidates_max']:>10,} "
              f"{r['error_pct_min']:>7.1f}% {r['error_pct_median']:>7.1f}% "
              f"{r['error_pct_max']:>7.1f}%")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"rows": rows}, indent=2) + "\n")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
