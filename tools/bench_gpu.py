#!/usr/bin/env python3
"""Compare the GPU backends (CUDA, raw i915, Level Zero, Vulkan, OpenCL) against the CPU.

    python3 tools/bench_gpu.py            # one run per workload
    python3 tools/bench_gpu.py --reps 5   # median of 5, warm-up discarded
    python3 tools/bench_gpu.py --modes "raw i915,opencl" --reps 5

Runs the same workloads in subprocesses, once per backend selection, and
prints MH/s. The CPU row disables every GPU path, including OpenCL. Every
digest is checked against hashlib before its number is reported, so a row
that appears here is a row that actually hashed.
"""

from __future__ import annotations

import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def worker() -> int:
    sys.path.insert(0, str(ROOT))
    from anubis_solver import AnubisSolver

    solver = AnubisSolver(threads=1)
    backend = os.environ.get("ANUBIS_BENCH_BACKEND", "auto")
    # The constructor applies saved per-algorithm preferences; override them
    # in memory so a benchmark mode measures the backend its name says.
    for alg in ("fast", "sha256"):
        solver.set_backend(alg, backend, save=False)
    ch = "ab" * 64
    out = {"gpu": solver.gpu, "backend": backend,
           "cpu_threads": solver.threads, "work": {}}

    def run_fast(d: int) -> float:
        t0 = time.perf_counter()
        n, r, _ = solver._native.solve_nibbles(ch, d, 1, 0)
        dt = time.perf_counter() - t0
        if hashlib.sha256((ch + str(n)).encode()).hexdigest() != r:
            raise SystemExit("fast digest mismatch")
        return n / dt / 1e6

    def run_bits(d: int) -> float:
        chh = "cd" * 64
        raw = bytes.fromhex(chh)
        use_le = raw[-1] >= 0x80
        t0 = time.perf_counter()
        n, r, _ = solver._native.solve_bits(chh, d, 1, 0)
        dt = time.perf_counter() - t0
        want = hashlib.sha256(raw + n.to_bytes(4, "little" if use_le else "big")).hexdigest()
        if want != r:
            raise SystemExit("sha256 digest mismatch")
        return n / dt / 1e6

    # One small dispatch to climb out of the idle clock state; the timed
    # rows below must not measure the governor.
    run_bits(20)
    reps = max(1, int(os.environ.get("ANUBIS_BENCH_REPS", "1")))
    for name, fn, d in (("fast d6", run_fast, 6), ("fast d7", run_fast, 7),
                        ("sha256 b24", run_bits, 24),
                        ("sha256 b26", run_bits, 26)):
        vals = [fn(d) for _ in range(reps)]
        out["work"][name] = {"mhs": statistics.median(vals),
                             "mhs_runs": vals}
    print("RESULT " + json.dumps(out), flush=True)
    return 0


def run_mode(env_extra: dict[str, str]) -> dict:
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.run([sys.executable, __file__, "--worker"], env=env,
                          capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit("worker failed")
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[7:])
    raise SystemExit("no result")


def main() -> int:
    if "--worker" in sys.argv:
        return worker()
    args = sys.argv[1:]
    reps = 1
    if "--reps" in args:
        reps = max(1, int(args[args.index("--reps") + 1]))
    select = None
    if "--modes" in args:
        select = [x.strip() for x in args[args.index("--modes") + 1].split(",")
                  if x.strip()]
    modes = [
        ("auto", {"ANUBIS_BENCH_BACKEND": "auto"}),
        ("raw i915", {"ANUBIS_BENCH_BACKEND": "i915"}),
        ("level zero", {"ANUBIS_BENCH_BACKEND": "levelzero"}),
        ("vulkan", {"ANUBIS_BENCH_BACKEND": "vulkan"}),
        ("opencl", {"ANUBIS_BENCH_BACKEND": "opencl"}),
        ("cpu", {"ANUBIS_BENCH_BACKEND": "cpu"}),
    ]
    if select is not None:
        modes = [(n, e) for (n, e) in modes if n in select]
    results = []
    for name, env in modes:
        env = dict(env)
        env["ANUBIS_BENCH_REPS"] = str(reps)
        res = run_mode(env)
        results.append((name, res))
        detail = res.get("gpu") if name == "auto" else name
        print(f"{name:<22} -> {detail}")
    print()
    keys = ("fast d6", "fast d7", "sha256 b24", "sha256 b26")
    header = f"{'workload':<12}" + "".join(f"{n.split(' ')[0][:8]:>10}" for n, _ in results)
    print(header)
    for key in keys:
        row = f"{key:<12}"
        for _, res in results:
            v = res["work"].get(key)
            row += f"{v['mhs']:>10.1f}" if v else f"{'-':>10}"
        print(row)
    print("(numbers are MH/s; modes above)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
