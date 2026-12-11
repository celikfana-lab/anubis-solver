#!/usr/bin/env python3
"""Isolate what libtpu rejects: the rewrite, or the changed bytes.

The ASM test now gets `Failed to read proto merge record for
xla.TpuExecutableProto split proto` on the first patched load. That message is
about reading the container, not about the program, so before touching anything
else we need to know which of two things broke:

    A  rewrite the body chunk with byte-identical content, but recompute the
       chunk hashes (which changes 16 bytes of the file). If this fails, the
       writer is at fault, not the patch.
    B  rewrite the chunk *and* flip one body byte. If A passes and this fails,
       the container is fine and the changed program is what is rejected.

Run on the TPU VM from the repo root:

    python3 src/google/tpu/isa/diag.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe  # noqa: E402


def main():
    args = type("A", (), {"rebuild": False, "window": 8192})()
    lib, donor, body_path, body = probe.setup(args)
    records = len(body) // probe.RECORD
    print(f"\n== diag: {records} records ==")

    sys.path.insert(0, probe.HERE)
    import pf_patch
    import pf_riegeli

    f = pf_patch.File(donor)
    ci, off, n = f.body_chunk()
    c = f.chunks[ci]
    print(f"  body chunk {ci}: offset {off}, {n} bytes, comp=0x{c['data'][0]:02x}, "
          f"nrec={int.from_bytes(c['header'][25:32], 'little')}, "
          f"decoded={int.from_bytes(c['header'][32:40], 'little')}")
    print(f"  file: {os.path.getsize(donor)} bytes, {len(f.chunks)} chunks")

    # --- A: rewrite with identical bytes -----------------------------------
    out = os.path.join(probe.WORK, "diag_rewrite.bin")
    probe.splice_word(donor, body_path, body, 0,
                      body[0:probe.RECORD], out)
    orig = open(donor, "rb").read()
    new = open(out, "rb").read()
    diff = [i for i in range(len(orig)) if i < len(new) and orig[i] != new[i]]
    print(f"\n== A rewrite, identical content: {len(diff)} bytes differ in the file ==")
    if diff:
        print(f"  first at {diff[0]}, last at {diff[-1]}")
    ok, res, line = probe.run_loaded(lib, out, args.window)
    print(f"  load: {'OK' if ok else 'FAIL'} {'' if ok else line}")
    a_ok = ok

    # --- B: rewrite and change one byte ------------------------------------
    flipped = bytearray(body)
    flipped[413 * probe.RECORD + 53] ^= 0x40
    out_b = os.path.join(probe.WORK, "diag_flip.bin")
    probe.splice_word(donor, body_path, flipped, 413,
                      bytes(flipped[413 * probe.RECORD:414 * probe.RECORD]), out_b)
    print("\n== B rewrite with one body byte flipped (record 413) ==")
    ok, res, line = probe.run_loaded(lib, out_b, args.window)
    print(f"  load: {'OK' if ok else 'FAIL'} {'' if ok else line}")

    # --- C: change a byte and leave the old hashes -------------------------
    import pf_patch as pp
    out_c = os.path.join(probe.WORK, "diag_stale.bin")
    f2 = pp.File(donor)
    ci2, off2, n2 = f2.body_chunk()
    rec2 = pf_riegeli.records_from_chunk(
        dict(type=f2.chunks[ci2]["header"][24], data=f2.chunks[ci2]["data"],
             num_records=1))[0]
    body2 = bytearray(rec2[off2:off2 + n2])
    body2[413 * probe.RECORD + 53] ^= 0x40
    f2.set_record(ci2, rec2[:off2] + bytes(body2) + rec2[off2 + n2:], rehash=False)
    f2.save(out_c)
    print("\n== C byte flipped, hashes left stale ==")
    ok, res, line = probe.run_loaded(lib, out_c, args.window)
    print(f"  load: {'OK (libtpu does not verify!)' if ok else 'FAIL'} {'' if ok else line}")

    print("\n== verdict ==")
    if a_ok and not diff:
        print("  A was byte-identical, so the hasher reproduces libtpu's own")
        print("  chunk hashes exactly.")
    if not a_ok:
        print("  the rewrite itself is broken: even an identical body is rejected.")
        print("  the writer must be fixed before any ASM test can run.")
    else:
        print("  the rewrite is accepted, so the container is fine.")
        print("  a byte change is what libtpu rejects -> it fingerprints the")
        print("  program, or the changed word is invalid in a way it detects.")
    return 0 if a_ok else 1


if __name__ == "__main__":
    sys.exit(main())
