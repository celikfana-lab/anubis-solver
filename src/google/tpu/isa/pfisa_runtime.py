#!/usr/bin/env python3
"""Call libtpu's own Pufferfish slot encoders, to use them as the assembler.

Layout recovered empirically from libtpu (0.0.54 for the original work, plus
0.0.50 for Colab's TPU runtime):

  instruction object T:  +0x48 -> operands, +0x50 -> oneof case (field no.)
  operands:              +0x10 = present mask, +0x18 + 4*i = operand i,
                         +0x1c = predication (default PREDICATION_ALWAYS = 15)
  encoded bundle:        51 bytes; each slot writes a fixed subrange.

The two wheels put the same 51-byte layout behind different call shapes:
0.0.54 has free `EncodeImpl` functions for some slots and member
`Encoder::Encode` for the rest; 0.0.50 uses member `Encode` everywhere. Both
were verified by encoding `vadd dest=1, vx=2, vy=3` and comparing bytes.
"""
import ctypes
import os
import struct

LIB = os.environ.get("LIBTPU", os.path.join(os.path.dirname(__file__),
      "../../../../../.venv/lib/python3.13/site-packages/libtpu/libtpu.so"))
DEFAULT_VERSION = "0.0.54"

# version -> {slot: (encode vaddr, is_member)}
_VERSIONS = {
    "0.0.54": {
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
    },
    "0.0.50": {
        "VectorAlu0":       (0x19491a00, True),
        "VectorAlu1":       (0x194a6560, True),
        "VectorExtended0":  (0x194d1fe0, True),
        "VectorExtended1":  (0x19506ad0, True),
        "Scalar0":          (0x19476c10, True),
        "Scalar1":          (0x19482290, True),
        "Misc":             (0x1946c430, True),
        "VectorLoad":       (0x1951a9a0, True),
        "VectorStore":      (0x19523890, True),
        "VectorResult0":    (0x1951c380, True),
        "VectorResult1":    (0x1951d4d0, True),
        "CmemLoad":         (0x19466870, True),
    },
}

SLOTS = _VERSIONS[DEFAULT_VERSION]
BUNDLE = 51


def detect_version():
    v = os.environ.get("LIBTPU_VERSION")
    if v:
        return v
    try:
        from importlib.metadata import version
        return version("libtpu")
    except Exception:
        return DEFAULT_VERSION


def slots_for(version):
    if version not in _VERSIONS:
        raise RuntimeError(
            "libtpu %s is not in the recovered address table (%s); run "
            "pfisa_extract.py against this wheel and add the addresses"
            % (version, ", ".join(sorted(_VERSIONS))))
    return dict(_VERSIONS[version])


class Lib:
    def __init__(self, path=LIB, version=None):
        self.path = os.path.realpath(path)
        self.lib = ctypes.CDLL(self.path, mode=ctypes.RTLD_LOCAL)
        self.version = version or detect_version()
        self.base = None
        for l in open("/proc/self/maps"):
            if self.path in l and l.split()[2] == "00000000":
                self.base = int(l.split("-")[0], 16); break
        if self.base is None:
            raise RuntimeError("libtpu base not found")
        self.slots = slots_for(self.version)
        self._load_slots_from_json()
        self._fn = {}

    def _load_slots_from_json(self):
        """Override hardcoded addresses with ones extracted for THIS wheel.

        pfisa_extract.py stamps `_version`; only a matching stamp is applied,
        because a 0.0.54 address table would crash a 0.0.50 wheel.
        """
        ops_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "pfisa_ops.json")
        try:
            import json
            ops = json.load(open(ops_path))
        except Exception:
            return
        if ops.get("_version") not in (None, self.version):
            return
        for slot, (addr, member) in list(self.slots.items()):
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
        struct.pack_into("<I", t, 0x1c, 15)      # PREDICATION_ALWAYS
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
    print("ok", ok, "version", lib.version)
    print(" ".join(f"{int.from_bytes(b[i:i+4],'little'):08x}" for i in range(0, BUNDLE - 3, 4)))
