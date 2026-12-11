#!/usr/bin/env python3
"""Host-side checks for the raw pxc program path: bundle -> program -> template.

No TPU silicon needed. This is the packaging half of the raw-ISA loader:

  A. BUNDLE   libtpu's own EncodeBundleInternal packs one and several slot
              instructions into a real 51-byte bundle.
  B. PROGRAM  a wire `TensorCoreProgram` parses in libtpu and encodes to a
              512-byte HBM chunk per 10 bundles; DecodeProgram accepts it.
  C. TEMPLATE a serialized executable is patched by replacing only field 12
              (pufferfish tensor-core program); every other byte survives.

The wire encoder (`pf_wire`) is dependency-free; `google.protobuf` is not
needed. Run from this directory:

    python3 test_pf_loader.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pf_bundle  # noqa: E402
import pf_program  # noqa: E402
import pf_template  # noqa: E402
import pf_wire  # noqa: E402
from pfisa_runtime import Lib  # noqa: E402

passed = failed = 0


def check(ok, what):
    global passed, failed
    if ok:
        passed += 1
        print("ok  ", what)
    else:
        failed += 1
        print("FAIL", what)


def main():
    lib = Lib()
    b = pf_bundle.Bundler(lib)

    # A. bundle encoding
    vadd = b.make([("VectorAlu0", 6, [1, 2, 3])])
    check(len(vadd.bytes) == 51, "vadd bundle is 51 bytes")
    check(vadd.bytes[-1] == 0xF8 or vadd.bytes[-1] == 0x00,
          "vadd bundle has a check byte")

    mixed = b.make([("VectorAlu0", 6, [1, 2, 3]),
                    ("VectorAlu1", 30, [4, 5, 6]),
                    ("Scalar0", 6, [])])
    check(len(mixed.bytes) == 51, "three-slot bundle is still 51 bytes")
    check(mixed.bytes != vadd.bytes, "three-slot bundle differs from vadd")
    check(mixed.bytes[50] == 0x00, "halt bundle ends with a zero check byte")

    try:
        b.make([("VectorAlu0", 6, [1, 2, 3]), ("VectorAlu0", 7, [1, 2, 3])])
        check(False, "duplicate slot is rejected")
    except ValueError:
        check(True, "duplicate slot is rejected")

    # B. program -> HBM
    prog10 = pf_wire.vadd_program(10)
    img, n = pf_program.encode_proto(lib, prog10)
    check(n == 10 and len(img) == 512, "10 wire bundles -> one 512B chunk")

    prog20 = pf_wire.vadd_program(20)
    img20, n20 = pf_program.encode_proto(lib, prog20)
    check(n20 == 20 and len(img20) == 1024, "20 wire bundles -> two 512B chunks")

    check(len(img) != len(b"".join([vadd.bytes] * 10)),
          "HBM image is bit-packed, not a bundle concatenation")
    check(img[:16] == vadd.bytes[:16],
          "HBM image starts with the first bundle's operands")

    shell = pf_program.Program(b, [b.halt()])
    check(shell.decode(img) == 10, "DecodeProgram round-trips the 10 bundles")
    check(shell.decode(img20) == 20, "DecodeProgram round-trips 20 bundles")

    try:
        pf_program.encode_proto(lib, pf_wire.vadd_program(7))
        check(False, "non-chunk-aligned program is rejected clearly")
    except ValueError as e:
        check("multiple of 10" in str(e), "non-chunk program is rejected clearly")

    # wire schema sanity: the exact bytes google.protobuf emits for one vadd
    one = pf_wire.vadd_program(1)
    check(one.hex().startswith("0a0c1a0a32080802100018012003"),
          "wire vadd matches the recovered proto schema")

    # C. executable template patch
    isa = (pf_wire.ld(12, prog10) + pf_wire.ld(19, b"sequencer-bytes") +
           pf_wire.ld(42, b"kernel-name"))
    exe = pf_wire.ld(1, isa) + pf_wire.ld(2, b"input-shape-bytes")
    check(pf_template.count_bundles(
        pf_template.first(isa, 12).value) == 10, "template has 10 bundles")

    newprog = pf_wire.program([pf_wire.bundle_valu(7, 1, 2, 3)
                               for _ in range(10)])
    patched = pf_template.patch(exe, newprog)
    isa2 = pf_template.first(patched, 1).value
    check(pf_template.first(isa2, 12).value == newprog,
          "patched tensor-core program is the new one")
    check(pf_template.first(isa2, 19).value == b"sequencer-bytes",
          "sequencer program survives the patch")
    check(pf_template.first(isa2, 42).value == b"kernel-name",
          "program name survives the patch")
    check(pf_template.first(patched, 2).value == b"input-shape-bytes",
          "top-level shape field survives the patch")

    try:
        pf_template.patch(exe, pf_wire.vadd_program(20))
        check(False, "bundle-count mismatch is rejected")
    except ValueError as e:
        check("bundle count mismatch" in str(e),
              "bundle-count mismatch is rejected")

    padded = pf_template.pad_to(pf_wire.vadd_program(3), 10)
    check(pf_template.count_bundles(padded) == 10,
          "pad_to grows a program with halt bundles")

    print("\n%d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
