#!/usr/bin/env python3
"""Call libtpu's own Pufferfish slot encoders, to use them as the assembler.

Layout recovered empirically from libtpu 0.0.54:
  instruction object T:  +0x48 -> operands, +0x50 -> oneof case (field no.)
  operands:              +0x10 = present mask, +0x18 + 4*i = operand i
  encoded bundle:        51 bytes; each slot writes a fixed subrange.
"""
import ctypes, os, struct

LIB = os.environ.get("LIBTPU", os.path.join(os.path.dirname(__file__),
      "../../../../../.venv/lib/python3.13/site-packages/libtpu/libtpu.so"))

# slot: (encode vaddr, is_member, bundle offset guess)
SLOTS = {
    "VectorAlu0":       (0x1272e540, False),
    "VectorAlu1":       (0x1272fbe0, False),
    "VectorExtended0":  (0x12736110, False),
    "VectorExtended1":  (0x1273cc20, False),
    "Scalar0":          (0x1272a5e0, True),
    "Scalar1":          (0x1272cf20, True),
    "Misc":             (0x12728280, True),
    "VectorLoad":       (0x1273e720, True),
    "VectorStore":      (0x12740980, True),
    "VectorResult0":    (0x1273f410, True),
    "VectorResult1":    (0x1273fb40, True),
    "CmemLoad":         (0x12727210, True),
}
BUNDLE = 51

class Lib:
    def __init__(self, path=LIB):
        self.path = os.path.realpath(path)
        self.lib = ctypes.CDLL(self.path, mode=ctypes.RTLD_LOCAL)
        self.base = None
        for l in open("/proc/self/maps"):
            if self.path in l and l.split()[2] == "00000000":
                self.base = int(l.split("-")[0], 16); break
        if self.base is None:
            raise RuntimeError("libtpu base not found")
        self.slots = dict(SLOTS)
        self._load_slots_from_json()
        self._fn = {}

    def _load_slots_from_json(self):
        """Override hardcoded 0.0.54 slot addresses with addresses recovered
        for THIS libtpu by pfisa_extract.py (pfisa_ops.json `encoder`).
        Keeps known is_member flags; falls back to hardcoded SLOTS."""
        ops_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "pfisa_ops.json")
        try:
            import json
            ops = json.load(open(ops_path))
        except Exception:
            return
        for slot, (addr, member) in SLOTS.items():
            enc = ops.get(slot, {}).get("encoder")
            if enc and enc[0]:
                self.slots[slot] = (enc[0], member)
    def fn(self, vaddr, member):
        key = (vaddr, member)
        if key not in self._fn:
            if member:
                proto = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
                                         ctypes.c_void_p, ctypes.c_void_p,
                                         ctypes.c_size_t)
            else:
                proto = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p,
                                         ctypes.c_void_p, ctypes.c_size_t)
            self._fn[key] = proto(self.base + vaddr)
        return self._fn[key]
    def encode(self, slot, case, mask=0, values=(), out=None):
        addr, member = self.slots.get(slot, SLOTS[slot])
        t = (ctypes.c_ubyte * 0x200)()
        ops = (ctypes.c_ubyte * 0x100)()
        if out is None:
            out = (ctypes.c_ubyte * BUNDLE)()
        else:
            out = (ctypes.c_ubyte * len(out)).from_buffer(out) if isinstance(out, bytearray) else out
        struct.pack_into("<Q", t, 0x48, ctypes.addressof(ops))
        struct.pack_into("<I", t, 0x50, case)
        struct.pack_into("<I", ops, 0x10, mask)
        for i, v in enumerate(values):
            struct.pack_into("<I", ops, 0x18 + 4 * i, v & 0xffffffff)
        f = self.fn(addr, member)
        if member:
            this = (ctypes.c_ubyte * 0x100)()
            ok = f(this, t, out, BUNDLE)
        else:
            ok = f(t, out, BUNDLE)
        return ok, bytes(out[:BUNDLE])

if __name__ == "__main__":
    import sys
    lib = Lib()
    slot = sys.argv[1]; case = int(sys.argv[2], 0)
    mask = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
    vals = [int(x, 0) for x in sys.argv[4:]]
    ok, b = lib.encode(slot, case, mask, vals)
    print("ok", ok)
    print(" ".join(f"{int.from_bytes(b[i:i+4],'little'):08x}" for i in range(0, BUNDLE - 3, 4)))
