#!/usr/bin/env python3
"""Head-to-head: the archived flixbrute solver (old/) vs libanubis_solver.

Metric: median wall time to solve the same fixed challenge at a fixed
difficulty, and speedup = old_ms / new_ms. Time is the honest metric because
both implementations start at nonce 0 and stop at the first hit any lane
finds, so their expected work is identical; the winning nonce (and therefore
the exact work) varies with thread scheduling.

At threads=1 the work is exact: the search is 0,1,2,...,hit, so the number of
candidates hashed is nonce+1. The old solver's FB_DEBUG line reports the exact
candidate count summed across lanes, and compare.py uses it to show how far
nonce+1 drifts once lanes run unevenly (t=1: 0%; t=4: up to -10%; t=8: one
-33% outlier). That is why the multi-thread table reports time, not a
nonce-derived rate.

Runs are pinned to the P-cores (0-7 on this i7-1260P). The new library is
measured twice where its default dispatch differs from its CPU kernel: `cpu`
pushes every accelerator threshold out of reach, `default` leaves the shipped
thresholds alone (Vulkan for 64-byte fast/sha256 here).

    taskset -c 0-7 ./compare.py
"""
from __future__ import annotations

import datetime
import json
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE / "bench_old"
NEW = HERE / "bench_new"
OUT = HERE / "results" / "old-vs-new.json"

CONFIGS = [
    ("fast", 5, [1, 4, 8]),
    ("sha256", 25, [1, 4, 8]),
    ("hashx", 24, [1, 4, 8]),
    ("argon2id", 5, [1, 4, 8]),
]

REPS = {
    ("fast", 1): 10, ("fast", 4): 15, ("fast", 8): 25,
    ("sha256", 1): 8, ("sha256", 4): 12, ("sha256", 8): 15,
    ("hashx", 1): 8, ("hashx", 4): 10, ("hashx", 8): 12,
    ("argon2id", 1): 8, ("argon2id", 4): 10, ("argon2id", 8): 12,
}
ROUNDS = 2

CPU_ENV = {
    "ANUBIS_CUDA_MIN_WORK": str(1 << 62),
    "ANUBIS_PTX_MIN_WORK": str(1 << 62),
    "ANUBIS_L0_MIN_WORK": str(1 << 62),
    "ANUBIS_VULKAN_MIN_WORK": str(1 << 62),
    "ANUBIS_OPENCL_MIN_WORK": str(1 << 62),
    "ANUBIS_TPU_MIN_WORK": str(1 << 62),
    "ANUBIS_NO_TPU": "1",
    "ANUBIS_GPU_ARGON2": "0",
    "ANUBIS_GPU_HASHX": "0",
    "ANUBIS_VULKAN_HASHX": "0",
}


def cpu_prefix() -> list[str]:
    cores = Path("/sys/devices/cpu_core/cpus")
    if cores.exists():
        try:
            return ["taskset", "-c", cores.read_text().strip()]
        except OSError:
            pass
    return []


def run(binary: Path, alg: str, difficulty: int, threads: int, reps: int,
        env_extra: dict[str, str], debug: bool = False) -> dict:
    env = dict(os.environ)
    env.update(env_extra)
    if debug:
        env["FB_DEBUG"] = "1"
    cmd = [*cpu_prefix(), str(binary), alg, str(difficulty), str(reps), str(threads)]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    if not line:
        raise RuntimeError(f"{' '.join(cmd)} failed rc={p.returncode}: {p.stderr}")
    rec = json.loads(line)
    rec["rc"] = p.returncode
    rec["exact_candidates"] = [int(m) for m in
                               re.findall(r"candidates=(\d+)", p.stderr)]
    return rec


def measure(alg: str, difficulty: int, threads: int, mode: str) -> dict:
    reps = REPS.get((alg, threads), 10)
    env = CPU_ENV if mode == "cpu" else {}
    old_runs, new_runs = [], []
    for r in range(ROUNDS):
        if r % 2 == 0:
            old_runs.append(run(OLD, alg, difficulty, threads, reps, {}, debug=True))
            new_runs.append(run(NEW, alg, difficulty, threads, reps, env))
        else:
            new_runs.append(run(NEW, alg, difficulty, threads, reps, env))
            old_runs.append(run(OLD, alg, difficulty, threads, reps, {}, debug=True))

    all_runs = old_runs + new_runs
    if not all(r["solved"] == r["reps"] and r["verified"] == r["reps"] for r in all_runs):
        raise RuntimeError(f"{alg} t={threads} {mode}: a run failed verification")

    def pool(runs):
        ms, nonces = [], []
        for r in runs:
            for m, n in r["samples"]:
                if n > 0 and m > 0:
                    ms.append(m)
                    nonces.append(n)
        return ms, nonces

    old_ms, old_nonces = pool(old_runs)
    new_ms, new_nonces = pool(new_runs)
    old_cand = [c for r in old_runs for c in r["exact_candidates"]]
    if len(old_cand) != len(old_ms):
        raise RuntimeError(f"{alg} t={threads}: candidate counter missing "
                           f"({len(old_cand)} lines for {len(old_ms)} solves)")

    def rate(ms_list, work_list):
        return statistics.median([w / (m / 1000.0)
                                  for m, w in zip(ms_list, work_list)])

    old_med_ms = statistics.median(old_ms)
    new_med_ms = statistics.median(new_ms)
    # Work is exact for the old solver (FB_DEBUG candidates); new falls back to
    # nonce+1, which is exact at t=1 and a tight estimate otherwise.
    old_rate = rate(old_ms, old_cand)
    new_rate = rate(new_ms, [n + 1 for n in new_nonces])

    return {
        "algorithm": alg,
        "difficulty": difficulty,
        "threads": threads,
        "mode": mode,
        "old_reps": len(old_ms),
        "new_reps": len(new_ms),
        "old_ms": old_med_ms,
        "new_ms": new_med_ms,
        "speedup_new_over_old": old_med_ms / new_med_ms,
        "old_work_exact_median": statistics.median(old_cand),
        "new_work_nonce_estimate_median": statistics.median([n + 1 for n in new_nonces]),
        "old_work_min": min(old_cand),
        "old_work_max": max(old_cand),
        "old_rate_exact": old_rate,
        "new_rate_estimate": new_rate,
        "new_kernel": new_runs[0].get("kernel", "?"),
        "new_version": new_runs[0].get("version", "?"),
        "old_runs": [{"median_ms": r["median_ms"],
                      "candidates": r["exact_candidates"]} for r in old_runs],
        "new_runs": [{"median_ms": r["median_ms"],
                      "samples": r["samples"],
                      "kernel": r.get("kernel")} for r in new_runs],
    }


def main() -> int:
    for b in (OLD, NEW):
        if not b.exists():
            print(f"missing {b}; run make first", file=sys.stderr)
            return 2

    rows: list[dict] = []
    for alg, difficulty, thread_list in CONFIGS:
        for threads in thread_list:
            row = measure(alg, difficulty, threads, "cpu")
            rows.append(row)
            print(f"  {alg:8s} t={threads:2d} cpu      old {row['old_ms']:8.1f} ms  "
                  f"new {row['new_ms']:8.1f} ms  new/old {row['speedup_new_over_old']:5.2f}x  "
                  f"({row['new_kernel']})", flush=True)

    for alg in ("fast", "sha256"):
        for threads in (1, 4, 8):
            row = measure(alg, 5 if alg == "fast" else 25, threads, "default")
            rows.append(row)
            print(f"  {alg:8s} t={threads:2d} default  old {row['old_ms']:8.1f} ms  "
                  f"new {row['new_ms']:8.1f} ms  new/old {row['speedup_new_over_old']:6.2f}x  "
                  f"({row['new_kernel']})", flush=True)

    meta = {
        "generated": datetime.datetime.now().astimezone().isoformat(),
        "cpu": next((l.split(":", 1)[1].strip()
                     for l in Path("/proc/cpuinfo").read_text().splitlines()
                     if l.startswith("model name")), "unknown"),
        "affinity": cpu_prefix() or "none",
        "kernel": platform.release(),
        "new_version": rows[0]["new_version"],
        "metric": "median wall time, speedup = old_ms / new_ms. Work is exact "
                  "for the old solver (FB_DEBUG candidates); the new solver's "
                  "work is nonce+1 because the public API reports no counter.",
        "estimator_check": "t=1 nonce+1 == candidates exactly; t=4 up to -10%; "
                           "t=8 one -33% outlier. Multi-thread work varies with "
                           "lane scheduling, so time is the primary metric.",
        "caveat": "In default mode the nibbles (fast) Vulkan path does not call "
                  "note_kernel(), so the library reports 'cpu'; the t=1 time "
                  "(~31 ms vs ~550 ms CPU) shows it is the GPU path.",
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"meta": meta, "rows": rows}, indent=2) + "\n")
    print(f"\nwrote {OUT}")

    print("\n| algorithm | threads | mode | old ms | new ms | new/old | work exact (old, median) | work est (new, median) | new kernel |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['algorithm']} | {r['threads']} | {r['mode']} | "
              f"{r['old_ms']:.1f} | {r['new_ms']:.1f} | "
              f"{r['speedup_new_over_old']:.2f}x | {r['old_work_exact_median']:,.0f} | "
              f"{r['new_work_nonce_estimate_median']:,.0f} | {r['new_kernel']} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
