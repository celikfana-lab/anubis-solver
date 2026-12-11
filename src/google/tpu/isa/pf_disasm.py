#!/usr/bin/env python3
"""Disassemble a pxc `TensorCoreProgram` with libtpu's own formatter.

`pxc::mnemonics::FormatterPf::FormatBundle` is the printer libtpu uses for its
compiler dumps. It takes a *parsed* `TensorCoreBundle` message, so this tool
parses the wire bytes with libtpu's `TensorCoreProgram::ParseFromArray`
(`pf_program.parse`) and then calls the free wrapper

    xla::jellyfish::FormatBundleWithLocation<pxc::mnemonics::FormatterPf,
                                             TensorCoreBundle>
        (const TensorCoreBundle&, long, const CompilerMetadata&)
        -> absl::StatusOr<std::string>          (sret at libtpu+0x115618a0)

The output is libtpu's own text, e.g.

    0:0x0   : {v3 = vadd.8x128.s32 v1, v2}

This is the tool that makes a Colab template readable on a machine without a
TPU: dump field 12 of the serialized executable (`pf_template.py --dump-program
FILE --out prog.bin`), copy `prog.bin` back, and disassemble it here.

    python3 pf_disasm.py prog.bin                 # all bundles
    python3 pf_disasm.py prog.bin --head 20       # first 20
    python3 pf_disasm.py prog.bin --tail 20       # last 20
    python3 pf_disasm.py prog.bin --start 100 --count 50
    python3 pf_disasm.py prog.bin --stats         # mnemonic histogram
"""
import argparse
import ctypes
import struct
import sys
import os
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pf_bundle      # noqa: E402
import pf_program     # noqa: E402
import pf_template    # noqa: E402

from pf_bundle import addr_set  # noqa: E402


class Disassembler:
    def __init__(self, lib=None):
        self.lib = lib or pf_bundle.Bundler().lib
        self._fn = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p,
                                    ctypes.c_void_p, ctypes.c_long,
                                    ctypes.c_void_p)(
            self.lib.base + addr_set(self.lib.version)["format"])
        self._meta = (ctypes.c_ubyte * 0x100)()

    def _bundle_ptrs(self, program_bytes):
        pbuf, n = pf_program.parse(self.lib, program_bytes)
        rep = struct.unpack_from("<Q", bytes(pbuf), 0x18)[0] & ~1
        repbuf = ctypes.string_at(rep, 8 + 8 * n)
        _alloc, size = struct.unpack_from("<II", repbuf, 0)
        if size != n:
            raise RuntimeError("parsed %d bundles, rep says %d" % (n, size))
        return [struct.unpack_from("<Q", repbuf, 8 + 8 * i)[0]
                for i in range(n)]

    def _format(self, bundle_ptr, index):
        sret = (ctypes.c_ubyte * 0x40)()
        self._fn(sret, bundle_ptr, index, self._meta)
        buf = bytes(sret)
        status = struct.unpack_from("<Q", buf, 0)[0]
        if status != 1:                      # absl::StatusOr: 1 == OK
            raise RuntimeError("formatter status %#x at bundle %d"
                               % (status, index))
        data, size = struct.unpack_from("<QQ", buf, 8)
        if size == 0:
            return ""
        if data > 0x1000 and size < (1 << 24):
            return ctypes.string_at(data, size).decode("utf-8", "replace")
        # libc++ short-string optimisation: inline bytes at +8, size in byte 8?
        raw = buf[8:8 + 24].split(b"\0")[0]
        return raw.decode("utf-8", "replace")

    def lines(self, program_bytes):
        ptrs = self._bundle_ptrs(program_bytes)
        for i, p in enumerate(ptrs):
            yield self._format(p, i)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("program", help="TensorCoreProgram wire bytes")
    ap.add_argument("--head", type=int, help="first N bundles")
    ap.add_argument("--tail", type=int, help="last N bundles")
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--count", type=int)
    ap.add_argument("--stats", action="store_true", help="mnemonic histogram")
    ap.add_argument("--grep", help="only lines containing this substring")
    args = ap.parse_args(argv)

    data = open(args.program, "rb").read()
    dis = Disassembler()
    n = pf_template.count_bundles(data)
    print("# %s: %d bundles" % (args.program, n), file=sys.stderr)

    if args.stats:
        c = Counter()
        for line in dis.lines(data):
            for tok in line.replace("{", " ").replace("}", " ").split():
                if "." in tok and tok[0] in "vs" and "=" not in tok:
                    c[tok] += 1
                    break
        for mnem, k in c.most_common():
            print("%8d  %s" % (k, mnem))
        return 0

    if args.head is not None:
        start, count = 0, args.head
    elif args.tail is not None:
        start, count = max(0, n - args.tail), args.tail
    else:
        start = args.start
        count = args.count if args.count is not None else (n - start)
    for i, line in enumerate(dis.lines(data)):
        if i < start:
            continue
        if i >= start + count:
            break
        if args.grep and args.grep not in line:
            continue
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
