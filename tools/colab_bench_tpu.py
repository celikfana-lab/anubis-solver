#!/usr/bin/env python3
"""Benchmark the TPU tiers on a Colab TPU runtime.

    colab run --tpu V5E1 --timeout 1800 tools/colab_bench_tpu.py

Measures, at several windows (the one tuning knob that matters):

  * HashX  (hashx_pjrt,  StableHLO, per-challenge compile)
  * SHA-256 (sha256_pjrt, the same kernel the .so's TPU backend uses)

Every row is a fresh process (the window is baked into the compiled module),
so the HashX rows each pay the ~14 s compile. Prints a table and a JSON blob
suitable for `results/`.
"""
import json
import os
import re
import subprocess
import sys

REPO = "https://github.com/celikfana-lab/anubis-solver.git"
BRANCH = "colab-tpu-test"
DEST = "/content/anubis-solver"
DATA = "9f3c1a7b24d5e8061c2b3a495867f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b"
HASHX_WINDOWS = [8192, 32768, 131072, 524288, 1048576, 4194304]
SHA_WINDOWS = [8192, 32768, 131072, 524288]
DIFFICULTY = 32


def run(cmd, **kw):
    print("+ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, **kw)


def libtpu():
    chosen = os.environ.get("LIBTPU")
    if chosen and os.path.isfile(chosen):
        return chosen
    for root, _dirs, files in os.walk("/usr/local/lib"):
        if "libtpu.so" in files:
            return os.path.join(root, "libtpu.so")
    return None


def bench(binary, args, window, hashes):
    cmd = [binary, "--lib", LIBTPU, "--window", str(window),
           "--difficulty", str(DIFFICULTY), "--bench-hashes", str(hashes),
           "--json"] + args
    r = run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr[-400:], flush=True)
        return None
    line = [l for l in r.stdout.splitlines() if l.startswith("{")]
    if not line:
        print(r.stdout[-400:], flush=True)
        return None
    text = line[-1].strip()
    if text.endswith("\\n"):
        text = text[:-2]
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        print("bad json:", line[-1][:200], flush=True)
        return None


def main():
    global LIBTPU
    print("[bench] start", flush=True)
    if not os.path.isdir(DEST):
        run(["git", "clone", "-q", "-b", BRANCH, REPO, DEST])
    else:
        run(["git", "-C", DEST, "fetch", "origin", BRANCH])
        run(["git", "-C", DEST, "reset", "--hard", "origin/" + BRANCH])
    tpu = os.path.join(DEST, "src", "google", "tpu")
    LIBTPU = libtpu()
    print("libtpu:", LIBTPU, flush=True)
    if not LIBTPU:
        print("no libtpu.so; not a TPU runtime", flush=True)
        return 1
    for name in ("hashx_pjrt", "sha256_pjrt"):
        r = run(["gcc", "-O2", "-I" + tpu, "-I" + os.path.join(DEST, "src", "hashx"),
                 "-o", "/tmp/" + name,
                 os.path.join(tpu, name + ".c"),
                 os.path.join(DEST, "src", "hashx", "hashx.c"), "-ldl"],
                capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-800:], flush=True)
            return 1

    out = {"when": "colab-bench", "difficulty": DIFFICULTY, "rows": []}
    for w in HASHX_WINDOWS:
        n = max(2_000_000, w * 8)
        row = bench("/tmp/hashx_pjrt", ["--data", DATA], w, n)
        if row:
            row["tier"] = "hashx"
            out["rows"].append(row)
            print("hashx   window=%-8d %8.2f MHash/s  compile=%.0f ms"
                  % (w, row["mhash_s"], row["compile_ms"]), flush=True)
    for w in SHA_WINDOWS:
        n = max(2_000_000, w * 8)
        row = bench("/tmp/sha256_pjrt", ["--challenge", DATA], w, n)
        if row:
            row["tier"] = "sha256"
            out["rows"].append(row)
            print("sha256  window=%-8d %8.2f MHash/s  compile=%.0f ms"
                  % (w, row["mhash_s"], row["compile_ms"]), flush=True)
    print("=== JSON ===", flush=True)
    print(json.dumps(out, indent=1), flush=True)
    open("/content/tpu-bench.json", "w").write(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
