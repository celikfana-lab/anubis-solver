#!/usr/bin/env python3
"""Probe the v5e instruction word on real silicon.

One job: answer the four questions that `pfasm` cannot, by changing one bit of
one instruction word at a time and looking at what the program returns.

    P0  baseline            load and run the compiled executable
    P1  opcode bits         byte 37 -> structural change (already known, control)
    P2  x width             is x 4 bits (byte 34 high nibble) or 6?
    P3  destination         which field decides where the result lands
    P4  y source            which field selects the second operand
    P5  full word sweep     every bit of bytes 32..39, for the record

Everything is measured, nothing is inferred: each probe is `patch one bit ->
--load -> run -> compare with the baseline`. The report says, per bit, whether
nothing changed, the data changed, or the program stopped.

Run this ON the TPU VM (the box with /dev/accel*), from the repo root:

    python3 src/google/tpu/isa/probe.py --setup        # deps + build + donor
    python3 src/google/tpu/isa/probe.py --quick        # 16 probes, ~2 minutes
    python3 src/google/tpu/isa/probe.py --full         # 64 probes, ~8 minutes

Output: a table on stdout and `probe_results.json` next to this file.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TPU = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(os.path.dirname(TPU)))
WORK = os.path.join(REPO, "work", "tpu")
RECORD = 64            # a word is 64 bytes, byte 63 = 0x55
MAGIC = 0x55

# The record whose op the compiler emits for `(iota + n) << 13`; it is the ALU
# form the assembler already reproduces byte for byte.
ALU_RECORD = 413
OPCODE_OFF = 37
X_OFF = 34

# Candidate operand fields, by byte and bit range. Each probe flips one bit.
CANDIDATES = {
    # Positive controls: these MUST change the answer. The immediate field was
    # located on silicon (bytes 53..54, value << 6), so flipping the bit that
    # adds one to the value has to be visible. If it is not, the harness is
    # broken and "no effect" from the operand bits means nothing.
    (53, 6): "immediate value bit 0 (control: must change)",
    (54, 1): "immediate value bit 9 (control: must change)",
    # (byte, bit) -> hypothesis
    (33, 0): "x high bit (6-bit x would spill here)",
    (33, 4): "x high bit, alternate",
    (34, 0): "dest, low nibble of byte 34",
    (34, 1): "dest, low nibble of byte 34",
    (34, 4): "x bit 0 (verified nibble)",
    (34, 7): "x bit 3 (verified nibble)",
    (35, 0): "y low bit",
    (35, 1): "y low bit",
    (35, 4): "y bit 4 / x bit 4 (spill)",
    (35, 5): "y bit 5 / x bit 5 (spill)",
    (35, 7): "y enable",
    (36, 0): "dest, low nibble of byte 36",
    (36, 1): "dest, low nibble of byte 36",
    (36, 4): "lane/sublane mask high nibble",
    (37, 0): "opcode f3 bit 0 (control: should change the op)",
    (37, 3): "opcode bit 0 (control: should change the op)",
}


# ----------------------------------------------------------------- setup ----


def run(cmd, **kw):
    """Run a command, stream nothing, return (rc, combined output)."""
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                       text=True, **kw)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def libtpu_path():
    rc, out = run([sys.executable, "-c",
                   "import libtpu, os; print(os.path.join(os.path.dirname(libtpu.__file__),'libtpu.so'))"])
    if rc == 0 and os.path.exists(out.strip()):
        return out.strip()
    for base in (os.environ.get("VIRTUAL_ENV", ""), sys.prefix, "/usr/local"):
        for pattern in ("lib/python3*/site-packages/libtpu/libtpu.so",):
            import glob
            hits = glob.glob(os.path.join(base, pattern))
            if hits:
                return hits[0]
    return None


def setup(args):
    print("== setup ==")
    if libtpu_path() is None:
        print("  libtpu not importable, installing (this is the big download)")
        rc, out = run([sys.executable, "-m", "pip", "install", "-q", "libtpu"])
        print(f"  pip libtpu: rc={rc} {out.strip().splitlines()[-1] if out.strip() else ''}")
    lib = libtpu_path()
    print(f"  libtpu.so: {lib}")
    if lib is None:
        raise SystemExit("no libtpu; pip install libtpu")

    # Riegeli chunk hashes: only needed to *write* a patched executable.
    rc, _ = run([sys.executable, "-c", "import highwayhash"])
    if rc != 0:
        # The package that actually ships it is highwayhash-cffi; plain
        # `highwayhash` does not resolve on PyPI at all.
        for pkg in ("highwayhash-cffi", "highwayhash"):
            print(f"  installing {pkg} (needed to rewrite the container)")
            rc, out = run([sys.executable, "-m", "pip", "install", "-q", pkg])
            print(f"  pip {pkg}: rc={rc}")
            if rc == 0:
                break
            tail = [l for l in out.strip().splitlines() if l][-1:]
            if tail:
                print(f"    {tail[0][:120]}")
        rc, _ = run([sys.executable, "-c", "import highwayhash"])
        if rc != 0:
            print("  using the bundled pure-Python HighwayHash (pf_highway.py)")
            rc, out = run([sys.executable, os.path.join(HERE, "pf_highway.py"), "--selftest"])
            print("  " + (out.strip().splitlines() or ["?"])[-1])
            if rc != 0:
                raise SystemExit("pf_highway does not match the reference vectors; "
                                 "refusing to write a container libtpu cannot read")

    asm_src = os.path.join(HERE, "pfasm.c")
    if args.rebuild or not os.path.exists(PFASM) or \
            os.path.getmtime(asm_src) > os.path.getmtime(PFASM):
        print("  building pfasm")
        rc, out = run(["cc", "-O2", "-std=c11", "-o", PFASM, asm_src])
        if rc != 0:
            print(out[-1500:])
            raise SystemExit("pfasm build failed")
    rc, out = run([PFASM, "--selftest"])
    print("  " + (out.strip().splitlines() or ["?"])[-1])
    if rc != 0:
        raise SystemExit("pfasm selftest failed")

    binary = os.path.join(TPU, "hashx_pjrt")
    src = os.path.join(TPU, "hashx_pjrt.c")
    if args.rebuild or not os.path.exists(binary) or \
            os.path.getmtime(src) > os.path.getmtime(binary):
        print("  building hashx_pjrt")
        hashx = os.path.join(REPO, "src", "hashx")
        rc, out = run(["cc", "-O2", "-I", TPU, "-I", hashx, "-o", binary, src,
                       os.path.join(hashx, "hashx.c"), "-ldl"])
        if rc != 0:
            print(out[-2000:])
            raise SystemExit("build failed")

    os.makedirs(WORK, exist_ok=True)
    if getattr(args, "kernel", False):
        donor = os.path.join(WORK, "probe_kernel.bin")
        if args.rebuild or not os.path.exists(donor):
            tmpl = os.path.join(HERE, "alu.mlir.tmpl")
            mlir = os.path.join(WORK, "probe_kernel.mlir")
            with open(mlir, "w") as fh:
                fh.write(open(tmpl).read().replace("{{K}}", "13"))
            print("  compiling the small alu kernel (fast to rewrite per probe)")
            rc, out = run([binary, "--lib", lib, "--mlir", mlir, "--serialize", donor])
            if rc != 0:
                print(out[-800:])
                raise SystemExit("small kernel compile failed")
            print(f"  {os.path.getsize(donor)} bytes")
        body_path = os.path.join(WORK, "probe_kernel_body.bin")
        if args.rebuild or not os.path.exists(body_path):
            body = extract_body(donor)
            with open(body_path, "wb") as fh:
                fh.write(body)
        else:
            body = open(body_path, "rb").read()
        print(f"  ready: {len(body) // RECORD} records, magic at byte 63 = 0x{body[63]:02x}")
        return lib, donor, body_path, body

    donor = os.path.join(WORK, "probe_donor.bin")
    if args.rebuild or not os.path.exists(donor):
        print("  compiling the donor kernel through PJRT (one compile, then cached)")
        env = dict(os.environ)
        rc, out = run([binary, "--lib", lib,
                       "--data", "00" * 64, "--window", "8192",
                       "--difficulty", "15", "--bench-hashes", "1",
                       "--serialize", donor], env=env)
        print("  " + (out.strip().splitlines()[-1] if out.strip() else f"rc={rc}"))
        if rc != 0:
            print(out[-2000:])
            raise SystemExit("donor compile failed")

    body_path = os.path.join(WORK, "probe_body.bin")
    if args.rebuild or not os.path.exists(body_path):
        print("  extracting the instruction body from the executable")
        body = extract_body(donor)
        with open(body_path, "wb") as fh:
            fh.write(body)
        print(f"  body: {len(body)} bytes, {len(body) // RECORD} records")
    else:
        body = open(body_path, "rb").read()

    if len(body) % RECORD != 0:
        raise SystemExit(f"body is not a multiple of {RECORD}")
    print(f"  ready: {len(body) // RECORD} records, "
          f"magic at byte 63 = 0x{body[63]:02x}")
    return lib, donor, body_path, body


# ---------------------------------------------------------------- patching --


PFASM = os.path.join(HERE, "CartmanMadeCarolKillHerSelfMaybeBecuaseHerHusbandWasTalkingToAn14YearOld")


def have_highwayhash():
    """Riegeli chunks must be re-hashed; pf_highway.py is the fallback."""
    rc, _ = run([sys.executable, "-c",
                 "import sys; sys.path.insert(0, %r); "
                 "import pf_riegeli; assert pf_riegeli._hh() is not None" % HERE])
    return rc == 0


def assemble_word(base_rec, overrides):
    """Build a full 64-byte word with pfasm from the original record.

    `overrides` is whatever the probe wants to change, expressed in the
    assembler's own syntax: `bits=0x......` for bytes 34..36, `imm=`,
    `f3=`, or an opcode mnemonic. This is the ASM path: the probe does not
    hand-write words, it asks the assembler for them.
    """
    op = (base_rec[OPCODE_OFF] >> 3) + 2
    line = f"op={op} {overrides}\n".replace("  ", " ")
    src = os.path.join(WORK, "probe_word.s")
    with open(src, "w") as fh:
        fh.write(line)
    # The record being replaced is its own template: unset fields are copied
    # verbatim, so the word differs from it only where the probe asked.
    rc, out = run([PFASM, "--template-hex", base_rec.hex(), "--asm", src, "--hex"])
    if rc != 0:
        return None, f"{out.strip().splitlines()[-1] if out.strip() else 'asm failed'}"
    word = bytes.fromhex(out.strip().splitlines()[0])
    if len(word) != RECORD or word[RECORD - 1] != MAGIC:
        return None, "asm produced a malformed word"
    return word, line.strip()


def patched_executable(donor, body_path, body, patches, out_path, via_asm=False):
    """Write a copy of the executable with `patches`.

    Each patch is (record, byte, value); with via_asm the whole record is
    re-emitted by pfasm instead of poked byte by byte.
    """
    sys.path.insert(0, HERE)
    import pf_patch
    import pf_riegeli

    new = bytearray(body)
    asm_note = []
    for patch in patches:
        rec, byte, value = patch[0], patch[1], patch[2]
        overrides = patch[3] if len(patch) > 3 else ""
        if via_asm:
            base = body[rec * RECORD:(rec + 1) * RECORD]
            word, note = assemble_word(base, overrides)
            if word is None:
                raise SystemExit(f"pfasm could not encode the probe: {note}")
            new[rec * RECORD:(rec + 1) * RECORD] = word
            asm_note.append(note)
        else:
            new[rec * RECORD + byte] = value & 0xff

    f = pf_patch.File(donor)
    ci, off, n = f.body_chunk()
    rec = pf_riegeli.records_from_chunk(
        dict(type=f.chunks[ci]["header"][24], data=f.chunks[ci]["data"],
             num_records=1))[0]
    if n != len(new):
        raise SystemExit(f"body size changed: {len(new)} vs {n}")
    f.set_record(ci, rec[:off] + bytes(new) + rec[off + n:], rehash=have_highwayhash())
    f.save(out_path)
    return out_path, asm_note


def extract_body(exe_path):
    """Body bytes of an already-serialized executable."""
    sys.path.insert(0, HERE)
    import pf_patch
    import pf_riegeli
    f = pf_patch.File(exe_path)
    ci, off, n = f.body_chunk()
    rec = pf_riegeli.records_from_chunk(
        dict(type=f.chunks[ci]["header"][24], data=f.chunks[ci]["data"],
             num_records=1))[0]
    return rec[off:off + n]


def splice_word(donor, body_path, body, rec, word, out_path):
    """Put an already-assembled 64-byte word at `rec` and save the executable."""
    sys.path.insert(0, HERE)
    import pf_patch
    import pf_riegeli

    if len(word) != RECORD:
        raise SystemExit(f"word is {len(word)} bytes, expected {RECORD}")
    new = bytearray(body)
    new[rec * RECORD:(rec + 1) * RECORD] = word

    f = pf_patch.File(donor)
    ci, off, n = f.body_chunk()
    rec_bytes = pf_riegeli.records_from_chunk(
        dict(type=f.chunks[ci]["header"][24], data=f.chunks[ci]["data"],
             num_records=1))[0]
    if n != len(new):
        raise SystemExit(f"body size changed: {len(new)} vs {n}")
    f.set_record(ci, rec_bytes[:off] + bytes(new) + rec_bytes[off + n:],
                 rehash=have_highwayhash())
    f.save(out_path)
    return out_path


def run_loaded(lib, path, show=8192, timeout=90):
    """Load a serialized executable and run it; return (ok, output-bytes, text).

    A timeout is a real result, not an error: a bit that makes the program hang
    mattered. Without this, one bad probe blocks the whole sweep forever.
    """
    try:
        rc, out = run([os.path.join(TPU, "hashx_pjrt"), "--lib", lib,
                       "--load", path, "--window", str(show)], timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, None, f"TIMEOUT after {timeout}s (the device never returned)"
    line = ""
    for candidate in out.splitlines():
        if "load-run" in candidate or "error" in candidate.lower():
            line = candidate
    if "load-run" not in line:
        return False, None, (out.strip().splitlines() or [""])[-1][:200]
    tail = line.split("bytes:", 1)[1].strip() if "bytes:" in line else ""
    return True, tail, line[:200]


def live_records(lib):
    """Records whose instructions actually change the kernel's answer.

    Compiling the same kernel with K and K+1 gives two bodies that differ only
    in the live instructions. Probing anything else measures dead code: the
    first ALU record in the body is usually setup machinery whose result is
    never used.
    """
    tmpl = os.path.join(HERE, "alu.mlir.tmpl")
    if not os.path.exists(tmpl):
        return []
    bodies = []
    for k in (13, 14):
        mlir = os.path.join(WORK, f"live_{k}.mlir")
        exe = os.path.join(WORK, f"live_{k}.bin")
        with open(mlir, "w") as fh:
            fh.write(open(tmpl).read().replace("{{K}}", str(k)))
        rc, out = run([os.path.join(TPU, "hashx_pjrt"), "--lib", lib,
                       "--mlir", mlir, "--serialize", exe])
        if rc != 0:
            return []
        try:
            bodies.append(extract_body(exe))
        except Exception:
            return []
    a, b = bodies
    if len(a) != len(b):
        return []
    return [r for r in range(len(a) // RECORD)
            if a[r * RECORD:(r + 1) * RECORD] != b[r * RECORD:(r + 1) * RECORD]]


def find_alu_record(body):
    """The first record with an encodable ALU opcode that pfasm round-trips."""
    for rec in range(len(body) // RECORD):
        w = body[rec * RECORD:(rec + 1) * RECORD]
        if not w[OPCODE_OFF]:
            continue
        word, _ = assemble_word(w, "")
        if word == w:
            return rec
    return None


# ------------------------------------------------------------------ probes --


def probe(args):
    lib, donor, body_path, body = setup(args)

    print("\n== P0 baseline ==")
    baseline_path = os.path.join(WORK, "probe_baseline.bin")
    shutil.copyfile(donor, baseline_path)
    ok, base_out, line = run_loaded(lib, baseline_path, args.window, args.timeout)
    if not ok:
        raise SystemExit(f"baseline failed: {line}")
    print(f"  output: {base_out}")
    rec_index = args.record
    if rec_index is None:
        live = live_records(lib)
        if live:
            print(f"  live records (differ between K and K+1): {live[:8]}")
            rec_index = live[0]
        if rec_index is None:
            rec_index = find_alu_record(body)
            if rec_index is None:
                raise SystemExit("no ALU record in this body: nothing to probe")
    base_rec = body[rec_index * RECORD:(rec_index + 1) * RECORD]
    print(f"  probing record {rec_index}: {base_rec.hex()}")
    print(f"  opcode byte 0x{base_rec[OPCODE_OFF]:02x} -> "
          f"{((base_rec[OPCODE_OFF] >> 3) + 2)} (f3={base_rec[OPCODE_OFF] & 7})")

    if args.full:
        probes = [(b, bit) for b in range(32, 40) for bit in range(8)]
        label = "full sweep of bytes 32..39"
    else:
        # Safest and most informative first. The byte-34 low nibble and byte 35
        # come last because a bad value there has already made the device hang.
        order = [(53, 6), (54, 1), (33, 0), (33, 4), (34, 4), (34, 7), (36, 4), (36, 0),
                 (36, 1), (37, 0), (37, 3), (35, 0), (35, 1), (35, 4),
                 (35, 5), (35, 7), (34, 0), (34, 1)]
        probes = [p for p in order if p in CANDIDATES]
        label = "candidate operand bits, safe ones first"


    print(f"\n== P1.. probe: {label} ({len(probes)} runs) ==")
    print(f"  {'idx':<5}{'byte.bit':<10}{'patch':<8}{'result':<10}hypothesis",
          flush=True)
    results = []
    for index, (byte, bit) in enumerate(probes):
        if index < args.skip:
            continue
        rec = rec_index
        value = base_rec[byte] ^ (1 << bit)
        out_path = os.path.join(WORK, f"probe_{byte}_{bit}.bin")
        overrides = ""
        if byte in (34, 35, 36):
            bits = base_rec[34] | (base_rec[35] << 8) | (base_rec[36] << 16)
            bits ^= 1 << ((byte - 34) * 8 + bit)
            overrides = f"bits=0x{bits:06x}"
        patched_executable(donor, body_path, body, [(rec, byte, value, overrides)],
                           out_path, via_asm=bool(overrides) and not args.raw)
        ok, out, line = run_loaded(lib, out_path, args.window, args.timeout)
        if not ok:
            verdict = "TIMEOUT" if "TIMEOUT" in line else "halt/error"
            detail = line
        elif out == base_out:
            verdict, detail = "no effect", "same output"
        else:
            verdict, detail = "CHANGED", str(out)[:40]
        hypothesis = CANDIDATES.get((byte, bit), "--")
        results.append(dict(byte=byte, bit=bit, value=value, verdict=verdict,
                            output=detail, hypothesis=hypothesis))
        print(f"  [{index:2d}] {byte}.{bit:<2} 0x{value:02x}  {verdict:<9} {hypothesis}",
              flush=True)
        if args.verbose:
            print(f"      {detail}")

    changed = [r for r in results if r["verdict"] == "CHANGED"]
    dead = [r for r in results if r["verdict"] == "no effect"]
    halts = [r for r in results if r["verdict"] == "halt/error"]
    print(f"\n  {len(changed)} bits change the output, {len(dead)} do nothing, "
          f"{len(halts)} stop the program")

    report = os.path.join(HERE, "probe_results.json")
    with open(report, "w") as f:
        json.dump(dict(baseline=base_out,
                       record=rec_index,
                       record_hex=base_rec.hex(),
                       probes=results), f, indent=1)
    print(f"  wrote {report}")
    print("\n  next: paste probe_results.json back, and the field map follows.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--setup", action="store_true", help="deps, build, donor, body")
    ap.add_argument("--quick", action="store_true", help="the 16 candidate bits")
    ap.add_argument("--full", action="store_true", help="all 64 bits of bytes 32..39")
    ap.add_argument("--rebuild", action="store_true", help="ignore caches")
    ap.add_argument("--record", type=int, default=None,
                    help="which record to probe (default: the first ALU record)")
    ap.add_argument("--kernel", action="store_true",
                    help="probe the small alu kernel instead of the HashX donor "
                         "(~100 KB to rewrite per probe instead of 6.8 MB)")
    ap.add_argument("--raw", action="store_true",
                    help="poke bytes instead of asking pfasm for the word")
    ap.add_argument("--window", type=int, default=8192,
                    help="bytes the kernel writes; the load buffer must be >= this")
    ap.add_argument("--timeout", type=int, default=90,
                    help="seconds to wait for one run before calling it a hang")
    ap.add_argument("--skip", type=int, default=0,
                    help="skip the first N probes (resume a sweep)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    if args.setup:
        setup(args)
        return 0
    if args.quick or args.full:
        return probe(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
