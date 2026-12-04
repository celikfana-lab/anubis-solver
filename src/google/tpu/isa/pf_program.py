#!/usr/bin/env python3
"""Pack pxc bundles into a real HBM program image, on the host, without XLA.

`EncoderPfTensorCore::EncodeProgramForHbmInternal` is libtpu's own program
packer. It requires the bundle count to be a multiple of `kBundlesPerDmaChunk`
and the destination span to be a multiple of 512 bytes. Empirically (and from
its own error text) the Pufferfish chunk is **10 bundles -> 512 bytes**; the
image is bit-packed, so it is *not* a concatenation of the 51-byte bundles.
That is why the returned image must come from libtpu, not from `b"".join`.

`DecodeProgram` round-trips the image, so the tests can prove the packer and
the unpacker agree without a TPU.

The program object is built by hand from the recovered proto layout:

    TensorCoreProgram
      +0x10  u32 has_bundles = 1
      +0x18  tagged pointer to the repeated-field rep
      +0x20  u32 bundle count
    rep  { u32 allocated_size; u32 size; u64 bundle_ptr[size] }

libtpu 0.0.54 only. Re-extract addresses with `pfisa_extract.py` on a new wheel.
"""
import ctypes
import os
import struct
import warnings

from pf_bundle import (Bundler, addr_set, _u64, _w64, _addr)
from pfisa_runtime import BUNDLE

# per-wheel addresses live in pf_bundle.ADDRS

BUNDLES_PER_CHUNK = 10
CHUNK_BYTES = 512


def _w32(buf, off, val):
    struct.pack_into("<I", buf, off, val)


def _r32(buf, off):
    return struct.unpack_from("<I", bytes(buf), off)[0]


def image_size(nbundles):
    """Padded HBM image size for nbundles (already chunk-aligned)."""
    return (nbundles // BUNDLES_PER_CHUNK) * CHUNK_BYTES


def _status(st):
    """Decode an absl::Status pointer returned by libtpu, or None if OK."""
    if not st:
        return None
    try:
        code = ctypes.c_uint32.from_address(st).value
        ptr = ctypes.c_uint64.from_address(st + 8).value
        size = ctypes.c_uint64.from_address(st + 0x10).value
        msg = ctypes.string_at(ptr, size).decode("utf-8", "replace")
    except Exception:
        return "status=%#x (message unreadable)" % st
    return "code=%d %s" % (code, msg)


class Program:
    """A padded, chunk-aligned pxc program ready for HBM."""

    def __init__(self, bundler, bundles, pad=True):
        self.bundler = bundler
        self.lib = bundler.lib
        bundles = list(bundles)
        if not bundles:
            raise ValueError("empty program")
        if pad:
            bundles += [bundler.halt() for _ in
                        range((-len(bundles)) % BUNDLES_PER_CHUNK)]
        if len(bundles) % BUNDLES_PER_CHUNK:
            raise ValueError("bundle count %d is not a multiple of %d"
                             % (len(bundles), BUNDLES_PER_CHUNK))
        self.bundles = bundles
        self._keep = []

        pbuf = (ctypes.c_ubyte * 0x80)()
        ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
            self.lib.base + self.bundler.addr["program_ctor"])
        ctor(pbuf, None)
        _w32(pbuf, 0x10, 1)

        n = len(bundles)
        rep = ctypes.create_string_buffer(8 + 8 * n)
        struct.pack_into("<II", rep, 0, n, n)
        for i, b in enumerate(bundles):
            _w64(rep, 8 + 8 * i, _addr(b.obj))
        _w64(pbuf, 0x18, _addr(rep) | 1)
        _w32(pbuf, 0x20, n)
        self._pbuf = pbuf
        self._rep = rep

    def hbm(self):
        size = image_size(len(self.bundles))
        out = (ctypes.c_ubyte * size)()
        fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                              ctypes.c_void_p,
                              ctypes.c_size_t)(
            self.lib.base + self.bundler.addr["encode_program_hbm"])
        ret = fn(self.bundler._enc, self._pbuf, out, size)
        if ret != 1:
            raise RuntimeError("pxc HBM encode failed: %s" % _status(ret))
        return bytes(out)

    def decode(self, image):
        buf = ctypes.create_string_buffer(bytes(image), len(image))
        sret = (ctypes.c_ubyte * 0x200)()
        fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p,
                              ctypes.c_void_p, ctypes.c_size_t)(
            self.lib.base + self.bundler.addr["decode_program"])
        fn(sret, _addr(buf), len(image))
        status = _u64(sret, 0)
        if status != 1:
            raise RuntimeError("DecodeProgram failed: %s" % _status(status))
        return _r32(sret, 8 + 0x20)


def encode(bundler, bundles, pad=True):
    return Program(bundler, bundles, pad=pad).hbm()


def parse(lib, program_bytes, cap=0x400):
    """Parse `TensorCoreProgram` wire bytes into a libtpu message buffer."""
    pbuf = (ctypes.c_ubyte * cap)()
    addrs = addr_set(lib.version)
    ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
        lib.base + addrs["program_ctor"])
    ctor(pbuf, None)
    fn = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_int)(lib.base + addrs["parse_program"])
    raw = bytes(program_bytes)
    if not fn(pbuf, raw, len(raw)):
        raise RuntimeError("TensorCoreProgram ParseFromArray failed")
    return pbuf, _r32(pbuf, 0x20)


_ENC_CACHE = {}


def encoder(lib):
    """A cached EncoderPfTensorCore for program packing."""
    key = id(lib)
    if key not in _ENC_CACHE:
        enc = (ctypes.c_ubyte * 0x100)()
        ctor = ctypes.CFUNCTYPE(None, ctypes.c_void_p)(
            lib.base + addr_set(lib.version)["enc_ctor"])
        ctor(enc)
        _ENC_CACHE[key] = enc
    return _ENC_CACHE[key]


def encode_proto(lib, program_bytes):
    """Pack already-serialized program wire bytes into an HBM image.

    This is the exact path the loader takes: the template carries these wire
    bytes, libtpu parses them, and its program encoder turns them into HBM.
    """
    pbuf, n = parse(lib, program_bytes)
    if not n or n % BUNDLES_PER_CHUNK:
        raise ValueError("program has %d bundles; the HBM packer needs a "
                         "non-zero multiple of %d (pad with halt bundles)"
                         % (n, BUNDLES_PER_CHUNK))
    size = image_size(n)
    out = (ctypes.c_ubyte * size)()
    fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_void_p, ctypes.c_size_t)(
        lib.base + addr_set(lib.version)["encode_program_hbm"])
    ret = fn(encoder(lib), pbuf, out, size)
    if ret != 1:
        raise RuntimeError("pxc HBM encode failed: %s" % _status(ret))
    return bytes(out), n


def check_version():
    """Warn when the wheel is not the one the addresses were recovered from."""
    try:
        from importlib.metadata import version
        v = version("libtpu")
    except Exception:
        return
    if v != "0.0.54" and not os.environ.get("ANUBIS_PF_ANY_VERSION"):
        warnings.warn(
            "pxc encoder addresses were recovered from libtpu 0.0.54, got %s; "
            "run pfisa_extract.py and update pf_bundle.py offsets" % v)


if __name__ == "__main__":
    check_version()
    b = Bundler()
    prog = Program(b, [b.make([("VectorAlu0", 6, [1, 2, 3])])])
    img = prog.hbm()
    print("bundles", len(prog.bundles), "image", len(img), "bytes")
    print("head", img[:64].hex())
    print("decode count", prog.decode(img))
