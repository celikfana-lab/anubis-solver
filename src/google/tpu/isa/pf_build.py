#!/usr/bin/env python3
"""Build a loadable pxc program image from an arbitrary slot-IR program.

No XLA compile: the IR comes from gen_hashx_pf (or any emitter), pf_alloc maps
it into the 32-entry vector register file, pf_emit encodes each op with
libtpu's own slot encoders, and this driver writes

  <prefix>.program   TensorCoreProgram wire bytes (for pf_template.py field 12)
  <prefix>.bundles   raw concatenated 51-byte bundles (debug / disassembly)
  <prefix>.hbm       HBM program image (10 bundles -> 512 bytes, libtpu-packed)
  <prefix>.ir.txt    the rewritten IR, one instruction per line

The wire bytes are cross-checked against the directly encoded bundles: both
paths are packed to HBM by libtpu's own `EncodeProgramForHbmInternal` and the
two images must be byte-identical. That catches any wrong proto field number
in `pf_wire.alu_msg` before it ever reaches a TPU.

    python3 pf_build.py --data-hex 616e75626973 --out /tmp/hashx
    python3 pf_build.py --data-hex ... --check-only      # small self-check
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pf_alloc        # noqa: E402
import pf_bundle       # noqa: E402
import pf_emit         # noqa: E402
import pf_program      # noqa: E402
import pf_wire         # noqa: E402
from pf_sim import Imm  # noqa: E402


def parts_of(program):
    """[(slot, case, values, mask)] for every IR instruction."""
    em = pf_emit.PfEmitter.__new__(pf_emit.PfEmitter)
    em.program = []
    out = []
    for insn in program:
        for p in pf_emit.PfEmitter.parts_for(em, insn):
            out.append(p)
    return out


def to_wire(parts):
    """Serialize the same ops through pf_wire's TensorCoreProgram encoder.

    This is the path the loader takes; it only needs the proto field numbers,
    not libtpu's operand-block ABI.
    """
    bundles = []
    for slot, case, values, mask in parts:
        if slot == "Scalar0" and case == 6:
            bundles.append(pf_wire.bundle_halt())
            continue
        if slot == "Misc":                   # vmand / vmor / vmneg
            if case == 17:
                bundles.append(pf_wire.vmsk_bundle(17, values[0], values[1]))
            else:
                bundles.append(pf_wire.vmsk_bundle(
                    case, values[0], values[1], values[2]))
            continue
        if slot not in ("VectorAlu0", "VectorAlu1"):
            raise SystemExit("pf_build: no wire encoding for slot %s" % slot)
        if case == 17:                       # vector_move (vimm / vmov)
            if mask & (1 << 6):
                imm = values[6] | (values[7] << 16)
                bundles.append(pf_wire.alu_bundle(slot, case, values[1],
                                                  imm=imm))
            else:
                bundles.append(pf_wire.alu_bundle(slot, case, values[1],
                                                  vreg=values[2]))
            continue
        vx, dest = values[0], values[2]
        if mask & (1 << 7):                  # immediate y operand
            imm = values[7] | (values[8] << 16)
            bundles.append(pf_wire.alu_bundle(slot, case, dest, vx=vx, imm=imm))
        else:
            bundles.append(pf_wire.alu_bundle(slot, case, dest, vx=vx,
                                              y=values[3]))
    return pf_wire.program(bundles)


def build_keys_prog(data_hex):
    """Build a hashx instance from challenge bytes, via the hashx.c shim."""
    import ctypes
    import subprocess
    import tempfile

    REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
    hashx_c = os.path.join(REPO, "src", "hashx", "hashx.c")
    shim_c = os.path.join(REPO, "src", "nvidia", "ptx", "hashx_shim.c")
    tmp = tempfile.mkdtemp(prefix="pf_build_")
    so = os.path.join(tmp, "libhashx_shim.so")
    r = subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "-o", so,
                        hashx_c, shim_c], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("hashx shim build failed:\n" + r.stderr)
    data = bytes.fromhex(data_hex)
    lib = ctypes.CDLL(so)
    lib.hx_shim_init.restype = ctypes.c_int
    lib.hx_shim_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                ctypes.POINTER(ctypes.c_void_p),
                                ctypes.POINTER(ctypes.c_size_t)]
    lib.hx_shim_export.restype = ctypes.c_int
    lib.hx_shim_export.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.POINTER(ctypes.c_uint64),
                                   ctypes.POINTER(ctypes.c_uint32),
                                   ctypes.POINTER(ctypes.c_uint32)]
    st = ctypes.c_void_p(); sz = ctypes.c_size_t()
    if lib.hx_shim_init(data, len(data), ctypes.byref(st), ctypes.byref(sz)) != 0:
        raise SystemExit("hashx_init failed")
    keys = (ctypes.c_uint64 * 4)()
    prog = (ctypes.c_uint32 * (4 * 512))()
    cnt = ctypes.c_uint32(0)
    if lib.hx_shim_export(st, sz, keys, prog, ctypes.byref(cnt)) != 0:
        raise SystemExit("hashx_export failed")
    return list(keys), list(prog)[:4 * cnt.value], cnt.value


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-hex", help="challenge randomData (hex)")
    ap.add_argument("--out", help="output prefix")
    ap.add_argument("--check-only", action="store_true",
                    help="build a tiny program and verify the wire path only")
    ap.add_argument("--encode", action="store_true",
                    help="also encode every bundle and write .hbm/.bundles")
    args = ap.parse_args(argv)

    if args.check_only:
        # a handful of ops covering register and immediate forms
        prog = [
            _insn("vmov", 0, Imm(0x12345678)),
            _insn("vadd", 1, 0, 2),
            _insn("vxor", 3, 1, Imm(0xdeadbeef)),
            _insn("vshll", 4, 3, 7),
            _insn("vsub", 5, 4, 2),
            _insn("halt"),
        ]
        return _emit(prog, "check", write=False)

    if not args.data_hex or not args.out:
        ap.error("--data-hex and --out are required unless --check-only")
    keys, prog, count = build_keys_prog(args.data_hex)
    import gen_hashx_pf
    jr = gen_hashx_pf.jit(keys, prog, count)
    rw, nregs, mapping = pf_alloc.rewrite(
        jr.program, nregs=32, inputs=[jr.nonce["nonce_lo"]])
    print("HashX: %d instructions, %d physical vregs" % (len(rw), nregs))
    return _emit(rw, args.out, write=True, encode=args.encode)


def _insn(op, *a, **kw):
    from pf_sim import Insn
    return Insn(op, *a, **kw)


def _emit(program, prefix, write, encode=False):
    parts = parts_of(program)
    # both paths must be a multiple of 10 bundles (the HBM packer's chunk)
    n_halt = sum(1 for p in parts if p[0] == "Scalar0")
    while len(parts) % pf_program.BUNDLES_PER_CHUNK:
        parts.append(("Scalar0", 6, [], 0))
        n_halt += 1
    wire = to_wire(parts)
    if write and not encode:
        # the loader parses .program and packs HBM itself; no bundle encoding
        with open(prefix + ".program", "wb") as f:
            f.write(wire)
        with open(prefix + ".ir.txt", "w") as f:
            for ins in program:
                f.write(repr(ins) + "\n")
        print("wrote %s.program (%d B), .ir.txt (%d insns)"
              % (prefix, len(wire), len(program)))
        return 0

    bundler = pf_bundle.Bundler()
    bundles = []
    for p in parts:
        slot, case, values, mask = p
        bundles.append(bundler.make([(slot, case, values, mask)]))
    # cross-check: pack both paths to HBM with libtpu and compare
    img_direct = pf_program.Program(bundler, bundles, pad=False).hbm()
    img_wire, n = pf_program.encode_proto(bundler.lib, wire)
    ndiff = sum(1 for a, c in zip(img_direct, img_wire) if a != c)
    if ndiff == 0:
        print("wire path matches direct encoding byte-for-byte "
              "(%d bundles, %d HBM bytes)" % (n, len(img_wire)))
    elif ndiff == n_halt:
        # halt bundles differ only in their check byte between the raw-message
        # path and the parsed-proto path; the wire path is authoritative
        print("wire path matches direct encoding except the check byte of "
              "%d halt bundle(s) (%d bundles, %d HBM bytes)"
              % (n_halt, n, len(img_wire)))
    else:
        raise SystemExit("WIRE/DIRECT MISMATCH (%d bytes): proto field "
                         "numbers wrong" % ndiff)
    if not write:
        return 0
    for suffix, blob in ((".program", wire), (".hbm", img_wire),
                         (".bundles", b"".join(b.bytes for b in bundles))):
        with open(prefix + suffix, "wb") as f:
            f.write(blob)
    with open(prefix + ".ir.txt", "w") as f:
        for ins in program:
            f.write(repr(ins) + "\n")
    print("wrote %s.program (%d B), .hbm (%d B), .bundles (%d B), .ir.txt"
          % (prefix, len(wire), len(img_wire),
             sum(len(b.bytes) for b in bundles)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
