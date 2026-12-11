#!/usr/bin/env python3
"""Recover the per-slot bit layout of the Pufferfish (pxc) 51-byte bundle.

HANDOFF §9.2 open item: "recover the exact map from
TensorCoreCodecBase<...>::EncodeBundle @ 0x1155d3b0 or by encoding one slot
at a time into a marker-filled buffer."

No hardware is needed. We call libtpu's own slot `EncodeImpl` twice per slot
with identical instruction but **maximally different operands** (all-zero vs
all-0xFFFFFFFF, full presence mask) into a zeroed output buffer. The slot
encoder only ORs bits, so:

  * bits that differ between the two encodings = bits written from operands;
  * bits set in both = constant bits the slot always writes (opcode, tags);
  * bits clear in both = not touched by this slot at all.

Slot byte ranges are the min/max byte that differs or is constant *for one
probe case*; this is NOT a proof of cross-slot disjointness -- real packing is
done by `TensorCoreCodecBase::EncodeBundle`. The full bundle is 51 bytes.

Output: pfisa_layout.json next to this file.

    python3 pf_layout.py
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pfisa_runtime import Lib, SLOTS, BUNDLE  # noqa: E402

OPS_JSON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pfisa_ops.json")

MASK_ALL = 0xFFFFFFFF

# how many u32 operands to fill; over-filling is harmless (encoder reads only
# what the case uses, and garbage in unused operands must not change output)
N_OPERANDS = 16


def bit_mask(buf):
    m = bytearray(len(buf))
    for i, b in enumerate(buf):
        m[i] = b
    return m


def recover_slot(lib, slot, case, n_operands=N_OPERANDS):
    """Return (written_mask, constant_mask, touched_range) as 51-byte masks."""
    full = (1 << n_operands) - 1
    ok0, lo = lib.encode(slot, case, mask=full, values=[0x00000000] * n_operands)
    ok1, hi = lib.encode(slot, case, mask=full, values=[MASK_ALL] * n_operands)
    okn, none_ = lib.encode(slot, case, mask=0, values=[MASK_ALL] * n_operands)
    # baseline: all-zero operands, no presence -> pure constant bits
    okc, const = lib.encode(slot, case, mask=0, values=[0x00000000] * n_operands)
    if not (ok0 and ok1 and okn and okc):
        raise RuntimeError(f"{slot} case {case}: encoder returned ok={ok0}/{ok1}/{okn}/{okc}")

    written = bytearray(BUNDLE)
    constant = bytearray(BUNDLE)
    touched = bytearray(BUNDLE)
    for i in range(BUNDLE):
        xor = lo[i] ^ hi[i]
        written[i] = _spread(xor)
        # constant bits = set in both, not explained by operands
        c = lo[i] & hi[i] & ~xor & 0xFF
        constant[i] = c
        touched[i] = _spread(xor | c)
    return {
        "slot": slot,
        "case": case,
        "written_bits": bytes(written).hex(),
        "constant_bits": bytes(constant).hex(),
        "touched_bits": bytes(touched).hex(),
        "touched_byte_range": _range(touched),
        "noop_equal": bytes(none_) == bytes(const),
        "ok": bool(ok0 and ok1 and okn and okc),
    }


def _spread(byte):
    return byte & 0xFF


def _range(mask):
    idx = [i for i, b in enumerate(mask) if b]
    if not idx:
        return None
    return [idx[0], idx[-1]]


def pick_case(ops, slot):
    if slot in ops and ops[slot].get("enc_cases"):
        keys = sorted(int(k) for k in ops[slot]["enc_cases"].keys())
        # skip case 5 (Noop); prefer a case that writes operand bits
        for k in keys:
            if k != 5 and keys:
                return k
        return keys[0]
    return None


def main():
    lib = Lib()
    ops = json.load(open(OPS_JSON))
    layout = {"bundle_size": BUNDLE, "slots": {}, "source": "empirical vs libtpu own encoder"}
    for slot in SLOTS:
        case = pick_case(ops, slot)
        if case is None:
            layout["slots"][slot] = {"slot": slot, "case": None, "note": "no recovered encoder cases"}
            continue
        info = recover_slot(lib, slot, case)
        layout["slots"][slot] = info
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pfisa_layout.json")
    with open(out, "w") as f:
        json.dump(layout, f, indent=1)
    print("wrote", out)
    for slot, info in layout["slots"].items():
        print(f"  {slot:16s} case={info.get('case')!s:5s} range={info.get('touched_byte_range')}")


if __name__ == "__main__":
    main()
