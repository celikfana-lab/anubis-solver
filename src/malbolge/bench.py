#!/usr/bin/env python3
"""Benchmark the Malbolge20 tier: reference interpreter vs fast20.

Fixtures:
  hello20.mb  the upstream sample (188 KB)
  loop100.mb  a 100-iteration C-subset loop (14.9 MB), generated via pyMalbolge
  tiny.mb     an 8-iteration loop with a function call (39.3 MB), generated

The generated fixtures are cached under .cache/ and rebuilt only when missing;
they need a pyMalbolge checkout (MALBOLGE_DIR or ../../../pyMalbolge).

    ./bench.py [--reps N]
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REF = HERE.parent.parent / "3rd_party" / "malbolge20-interpreter" / "malbolge20"
HELLO = HERE.parent.parent / "3rd_party" / "malbolge20-interpreter" / "sample" / "hello20.mb"
CACHE = HERE / ".cache"
RESULTS = HERE / "results"
Pymalbolge = Path(os.environ.get("MALBOLGE_DIR", HERE.parent.parent.parent / "pyMalbolge"))

SOURCES = {
    "loop100": "int main() { int i; i=0; while (i < 100) { i = i + 1; } return 0; }",
    "tiny": """
int g[8];
int twice(int x) { return x + x; }
int main() { int i; i=0; while (i < 8) { g[i] = twice(i); i = i + 1; } return 0; }
""",
}


def build_fixture(name: str) -> Path:
    out = CACHE / f"{name}.mb"
    if out.exists():
        return out
    CACHE.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Pymalbolge))
    from malbolge.compiler.c2mg import compile_c_to_mg
    from malbolge.compiler.mg2mc import translate_mg_to_mc
    from malbolge.compiler.mc2mb import assemble_mc_to_mb
    mb = assemble_mc_to_mb(translate_mg_to_mc(compile_c_to_mg(SOURCES[name])))
    out.write_text(mb)
    return out


def run(cmd: list[str], reps: int) -> tuple[list[float], bytes, bytes]:
    times, outs, errs = [], None, b""
    for _ in range(reps):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, capture_output=True, timeout=600)
        dt = time.perf_counter() - t0
        if p.returncode != 0:
            raise SystemExit(f"{' '.join(cmd)} failed rc={p.returncode}: {p.stderr[:300]}")
        if outs is None:
            outs = p.stdout
        elif p.stdout != outs:
            raise SystemExit(f"{' '.join(cmd)} produced different output across runs")
        times.append(dt * 1000.0)
        errs = p.stderr
    return times, outs, errs


def bench_program(path: Path, reps: int) -> dict:
    ref_ms, ref_out, _ = run([str(REF), str(path)], reps)
    fast_ms, fast_out, fast_err = run([str(HERE / "fast20"), "--stats", str(path)], reps)
    if ref_out != fast_out:
        raise SystemExit(f"{path.name}: output mismatch between reference and fast20")
    instr = None
    for line in fast_err.decode(errors="replace").splitlines():
        if "instructions in" in line:
            instr = int(line.split("fast20: ")[1].split(" instructions")[0])
    m = {"program": path.name, "bytes": path.stat().st_size,
         "instructions": instr,
         "reference_ms": statistics.median(ref_ms),
         "fast20_ms": statistics.median(fast_ms),
         "ref_ms_all": ref_ms, "fast_ms_all": fast_ms}
    m["speedup"] = m["reference_ms"] / m["fast20_ms"]
    m["ref_mips"] = instr / (m["reference_ms"] / 1000.0) / 1e6
    m["fast_mips"] = instr / (m["fast20_ms"] / 1000.0) / 1e6
    return m


def bench_native_sha256(reps: int) -> dict:
    rows = []
    for n in (64, 1024):
        data = os.urandom(n)
        times = []
        for _ in range(reps):
            t0 = time.perf_counter()
            subprocess.run([str(HERE / "sha256")], input=data, capture_output=True, check=True)
            times.append(time.perf_counter() - t0)
        ms = statistics.median(times) * 1000.0
        rows.append({"bytes": n, "ms": ms, "hashes_per_sec": 1000.0 / ms})
    return {"rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--big-reps", type=int, default=3)
    args = ap.parse_args()

    if not (HERE / "fast20").exists() or not (HERE / "sha256").exists():
        raise SystemExit("build first: make")

    programs = [HELLO] + [build_fixture(n) for n in SOURCES]
    reps = [args.reps, args.big_reps, args.big_reps]
    rows = [bench_program(p, r) for p, r in zip(programs, reps)]

    print(f"CPU: {next(l.split(':')[1].strip() for l in open('/proc/cpuinfo') if l.startswith('model name'))}")
    print()
    print("| program | size | instructions | reference ms | fast20 ms | speedup | reference M/s | fast20 M/s |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(f"| {r['program']} | {r['bytes']:,} | {r['instructions']:,} | "
              f"{r['reference_ms']:.1f} | {r['fast20_ms']:.1f} | {r['speedup']:.2f}x | "
              f"{r['ref_mips']:.2f} | {r['fast_mips']:.1f} |")

    native = bench_native_sha256(args.reps)
    print()
    print("| native sha256.c input | ms | hashes/s |")
    print("|---:|---:|---:|")
    for r in native["rows"]:
        print(f"| {r['bytes']} B | {r['ms']:.2f} | {r['hashes_per_sec']:.1f} |")

    RESULTS.mkdir(exist_ok=True)
    cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo")
               if l.startswith("model name"))
    (RESULTS / "bench.json").write_text(json.dumps(
        {"cpu": cpu, "rows": rows, "native": native}, indent=2) + "\n")
    print(f"\nwrote {RESULTS / 'bench.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
