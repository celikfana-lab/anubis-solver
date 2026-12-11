#!/usr/bin/env python3
"""Extract the Pufferfish (pxc) slot ISA from libtpu.so.

Static part: locate the per-slot formatter's opcode switch table and the
generated "ProtoToEnv...Generated" mnemonic literals.
Encoder part: locate EncodeImpl's switch table and the constant each case
ORs into the instruction word.

This is a reverse-engineering aid, not a supported libtpu interface.
"""
import re, struct, subprocess, sys, json, os
from elftools.elf.elffile import ELFFile

LIB = os.environ.get("LIBTPU", os.path.join(os.path.dirname(__file__),
      "../../../../../.venv/lib/python3.13/site-packages/libtpu/libtpu.so"))

class Elf:
    def __init__(self, path):
        self.f = open(path, "rb"); self.e = ELFFile(self.f)
        self.sections = []
        for s in self.e.iter_sections():
            self.sections.append((s["sh_addr"], s["sh_addr"] + s["sh_size"],
                                  s["sh_offset"], s.name))
        st = self.e.get_section_by_name(".symtab")
        self.syms = []
        for s in st.iter_symbols():
            if s.name:
                self.syms.append((s["st_value"], s["st_size"], s.name))
        self.d = None
    def data(self):
        if self.d is None:
            self.f.seek(0); self.d = self.f.read()
        return self.d
    def cstr(self, a, n=160):
        for lo, hi, off, name in self.sections:
            if lo <= a < hi and name in (".rodata", ".lrodata"):
                b = self.data()[off + (a - lo): off + (a - lo) + n]
                b = b.split(b"\0")[0]
                try:
                    s = b.decode("ascii")
                except UnicodeDecodeError:
                    return ""
                return s if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s) else ""
        return ""

def demangle(names):
    p = subprocess.run(["c++filt", "-n"], input="\n".join(names),
                       capture_output=True, text=True)
    return p.stdout.splitlines()

LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$")

def disasm(path, addr, size):
    out = subprocess.run(["objdump", "-d", f"--start-address={addr}",
                          f"--stop-address={addr+size}", path],
                         capture_output=True, text=True).stdout
    ins = {}
    for l in out.splitlines():
        m = LINE.match(l)
        if m:
            ins[int(m.group(1), 16)] = (len(m.group(2).split()) // 1,
                                        m.group(3).strip())
    return ins

def walk(ins, a):
    seq = []
    while a in ins:
        size, txt = ins[a]
        seq.append((a, txt))
        if txt.startswith(("jmp", "ret")):
            break
        a += size
    return seq

def find_switch(ins, start):
    """return (table_addr, bias, count) for the opcode dispatch switch"""
    order = sorted(ins)
    for i, a in enumerate(order):
        size, txt = ins[a]
        if "movslq" not in txt or ",4)" not in txt:
            continue
        # the LUT base is loaded by a RIP-relative lea shortly before
        table = None
        j0 = None
        for j in range(i - 1, max(i - 8, -1), -1):
            pt = ins[order[j]][1]
            m = re.search(r"# ([0-9a-f]+)", pt)
            if m and "lea" in pt and "%rip" in pt:
                table = int(m.group(1), 16); j0 = j; break
        if table is None:
            continue
        bias = count = None
        for k in range(j0 - 1, max(j0 - 14, -1), -1):
            t = ins[order[k]][1]
            m2 = re.search(r"add\s+\$0x([0-9a-f]+),%(\w+)", t)
            if m2 and bias is None:
                v = int(m2.group(1), 16)
                if v & 0x80000000:
                    v -= 1 << 32
                bias = -v
                reg = m2.group(2)
            m3 = re.search(r"cmp\s+\$0x([0-9a-f]+),%(\w+)", t)
            if m3 and count is None:
                count = int(m3.group(1), 16) + 1
        if bias is not None and count is not None:
            return table, bias, count
    return None

MNEM = re.compile(r"^[vs][a-z0-9]+(?:[.][a-z0-9_.]+)+$")

def slot_report(elf, path, sym_sub, formatter_sub, dem):
    enc = fmt = None
    fmt_re = re.compile(r"^pxc::mnemonics::" + re.escape(formatter_sub) + r"\(")
    enc_re = re.compile(r"^asic_sw::deepsea::pxc::isa::(?:\(anonymous namespace\)::)?"
                        r"(?:EncodeImpl|" + re.escape(sym_sub) + r"Encoder::Encode)\(")
    for (a, sz, n), d in zip(elf.syms, dem):
        if enc_re.match(d) and sym_sub in d:
            if enc is None or sz > enc[1]:
                enc = (a, sz)
        if fmt_re.match(d):
            if fmt is None or sz > fmt[1]:
                fmt = (a, sz)
    rep = {"encoder": enc, "formatter": fmt}
    if fmt:
        ins = disasm(path, fmt[0], fmt[1])
        sw = find_switch(ins, fmt[0])
        rep["fmt_switch"] = sw
        if sw:
            table, bias, count = sw
            data = elf.data()
            vals = struct.unpack(f"<{count}i", data[table:table + 4 * count])
            cases = {}
            for i, v in enumerate(vals):
                tgt = table + v
                seq = walk(ins, tgt)
                strs = []
                for _, txt in seq:
                    for m in re.finditer(r"# ([0-9a-f]+)", txt):
                        s = elf.cstr(int(m.group(1), 16))
                        if s:
                            strs.append(s)
                mn = [s for s in strs if MNEM.match(s)]
                cases[i + bias] = {"target": hex(tgt), "mnemonics": mn,
                                   "keys": [s for s in strs if s != "opcode"][:8]}
            rep["cases"] = cases
    if enc:
        ins = disasm(path, enc[0], enc[1])
        sw = find_switch(ins, enc[0])
        rep["enc_switch"] = sw
        if sw:
            table, bias, count = sw
            data = elf.data()
            vals = struct.unpack(f"<{count}i", data[table:table + 4 * count])
            ec = {}
            for i, v in enumerate(vals):
                tgt = table + v
                seq = walk(ins, tgt)
                op = None; andm = None; orv = None
                for _, txt in seq:
                    m = re.search(r"and\s+\$0x([0-9a-f]+),", txt)
                    if m and andm is None:
                        andm = int(m.group(1), 16) & 0xffffffff
                    m = re.search(r"or\s+\$0x([0-9a-f]+),", txt)
                    if m and orv is None:
                        orv = int(m.group(1), 16) & 0xffffffff
                shift = None
                if andm is not None:
                    cleared = (~andm) & 0xffffffff
                    if cleared:
                        shift = (cleared & -cleared).bit_length() - 1
                if orv is not None:
                    if shift is None:
                        shift = 0
                    op = (orv & ((~andm) & 0xffffffff if andm is not None else 0xffffffff)) >> shift
                ec[i + bias] = {"target": hex(tgt), "opcode": op, "shift": shift,
                                "and": andm, "or": orv,
                                "first": seq[0][1] if seq else None}
            rep["enc_cases"] = ec
    return rep

if __name__ == "__main__":
    elf = Elf(LIB); path = LIB
    dem = demangle([n for _, _, n in elf.syms])
    out = {}
    for slot, sub, fmt in [
        ("VectorAlu0", "TensorCoreVectorAlu0", "ProtoToEnvVectorAlu0Generated"),
        ("VectorAlu1", "TensorCoreVectorAlu1", "ProtoToEnvVectorAlu1Generated"),
        ("VectorExtended0", "TensorCoreVectorExtended0", "ProtoToEnvVectorExtended0Generated"),
        ("VectorExtended1", "TensorCoreVectorExtended1", "ProtoToEnvVectorExtended1Generated"),
        ("Scalar0", "TensorCoreScalar0", "ProtoToEnvScalar0Generated"),
        ("Scalar1", "TensorCoreScalar1", "ProtoToEnvScalar1Generated"),
        ("Misc", "TensorCoreMisc", "ProtoToEnvMiscGenerated"),
        ("VectorLoad", "TensorCoreVectorLoad", "ProtoToEnvVectorLoadGenerated"),
        ("VectorStore", "TensorCoreVectorStore", "ProtoToEnvVectorStoreGenerated"),
        ("VectorResult0", "TensorCoreVectorResult0", "ProtoToEnvVectorResult0Generated"),
        ("VectorResult1", "TensorCoreVectorResult1", "ProtoToEnvVectorResult1Generated"),
        ("CmemLoad", "TensorCoreCmemLoad", "ProtoToEnvCmemLoadGenerated"),
    ]:
        try:
            out[slot] = slot_report(elf, path, sub, fmt, dem)
        except Exception as e:
            out[slot] = {"error": repr(e)}
        print(slot, "ok", file=sys.stderr)
    try:
        from importlib.metadata import version as _pkgver
        out["_version"] = _pkgver("libtpu")
    except Exception:
        out["_version"] = None
    json.dump(out, open(os.path.join(os.path.dirname(__file__), "pfisa_ops.json"), "w"), indent=1)
    for slot, r in out.items():
        print(f"== {slot} enc={r.get('encoder')} fmt={r.get('formatter')} "
              f"fcases={len(r.get('cases', {}))} ecases={len(r.get('enc_cases', {}))}")
