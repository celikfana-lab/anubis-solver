#!/usr/bin/env python3
"""On a TPU VM: compile the StableHLO donors, extract and decode their vxc bodies.

Run from anywhere in a clone of the test branch:
    python3 src/google/tpu/asm/vxc_prep.py
Outputs go to <repo>/work/vxcbench/.
"""
from __future__ import annotations

import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
TPU = os.path.join(REPO, "src", "google", "tpu")
WORK = os.path.join(REPO, "work", "vxcbench")
sys.path.insert(0, HERE)


def find_libtpu() -> str:
    try:
        import libtpu
        p = os.path.join(os.path.dirname(libtpu.__file__), "libtpu.so")
        if os.path.exists(p):
            return p
    except Exception:
        pass
    pats = [
        "/usr/local/lib/python*/dist-packages/libtpu/libtpu.so",
        "/usr/local/lib/python*/site-packages/libtpu/libtpu.so",
        os.path.join(REPO, ".venv/lib/python*/site-packages/libtpu/libtpu.so"),
    ]
    for pat in pats:
        hits = glob.glob(pat)
        if hits:
            return hits[0]
    raise SystemExit("could not locate libtpu.so")


def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    p = subprocess.run(cmd, text=True, capture_output=True, **kw)
    if p.stdout:
        print(p.stdout[-3000:], flush=True)
    if p.returncode:
        print(p.stderr[-4000:], file=sys.stderr, flush=True)
        raise SystemExit(p.returncode)
    return p.stdout


def main():
    os.makedirs(WORK, exist_ok=True)
    lib = find_libtpu()
    print("libtpu:", lib, flush=True)
    hx = os.path.join(TPU, "hashx_pjrt")
    bench = os.path.join(TPU, "vxc_bench_pjrt")
    if not (os.path.exists(hx) and os.path.exists(bench)):
        run(["make", "-C", TPU, "hashx_pjrt", "vxc_bench_pjrt"])

    from gen_donor import iota, large
    donors = {
        "small": iota(),
        "large": large(steps=500),
    }
    for kind, text in donors.items():
        mlir = os.path.join(WORK, kind + ".mlir")
        open(mlir, "w").write(text)
        exe = os.path.join(WORK, kind + ".bin")
        if not os.path.exists(exe):
            run([hx, "--lib", lib, "--mlir", mlir, "--serialize", exe])
        print(kind, "exe bytes", os.path.getsize(exe), flush=True)

    from vxc_codec import VxcRuntime, decode_body, extract_body
    rt = VxcRuntime()
    for kind in donors:
        exe = os.path.join(WORK, kind + ".bin")
        body = extract_body(exe)
        open(os.path.join(WORK, kind + ".body"), "wb").write(body)
        prog = decode_body(rt, body)
        print(kind, "bundles", len(prog.bundles), flush=True)
        open(os.path.join(WORK, kind + ".proto.txt"), "w").write(str(prog))
        slots = []
        mem = []
        for i, b in enumerate(prog.bundles):
            names = [f.name for f, _ in b.ListFields()]
            slots.append("%5d %s" % (i, " ".join(names)))
            for slot in ("vector_load_0", "vector_load_1", "vector_load_2",
                         "vector_store", "scalar_alu"):
                if b.HasField(slot):
                    mem.append("RECORD %d slot %s:\n%s" % (i, slot, getattr(b, slot)))
                    break
        open(os.path.join(WORK, kind + ".slots.txt"), "w").write("\n".join(slots) + "\n")
        open(os.path.join(WORK, kind + ".mem.txt"), "w").write("\n".join(mem) + "\n")
        print(kind, "mem records", len(mem), flush=True)
    print("DONE", WORK)


if __name__ == "__main__":
    main()
