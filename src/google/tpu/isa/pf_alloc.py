#!/usr/bin/env python3
"""Liveness and linear-scan register allocation for the pxc slot-IR.

The pxc vector destination field is 5 bits (verified by encoding dest=0..512:
the value wraps with period 32), so a program may name vregs 0..31. The
current HashX JIT is correctness-first and never reuses a vreg; its monotonic
counter reaches ~33k. Liveness is far smaller, but not free:

    peak_live (HashX, 512-insn program, 8 lanes) ≈ 88
    peak_live with one bounded shift register + cached all-ones ≈ 59

`analyze` is the ground truth for the live set; `rewrite` maps a program into
0..nregs-1 when the peak fits, and raises with the required count otherwise.
Spilling is deliberately not implemented: pxc vector load/store + address
setup is silicon-pending, and a wrong spill is worse than a clear failure.

The IR is not SSA (the eight HashX state registers are written repeatedly), so
an interval runs from the first definition to the last use. That is
conservative and keeps a mutable register in one physical spot.

An external input (the nonce register, which is never defined) is included as
a live range starting at 0; `rewrite` returns the final mapping so the caller
can find it.
"""
from pf_sim import HALT, VSEL, VSELM, Insn


def uses(ins):
    out = []
    for x in (ins.a, ins.b):
        if isinstance(x, int):
            out.append(x)
    if ins.op in (VSEL, VSELM) and isinstance(ins.imm, int):
        out.append(ins.imm)
    return out


def intervals(program, inputs=()):
    """[(first_def, last_use, vreg)] for every named vreg."""
    first = {v: 0 for v in inputs}
    for i, ins in enumerate(program):
        if isinstance(ins.dst, int):       # mask-register dests are separate
            first.setdefault(ins.dst, i)
    last = dict((v, d) for v, d in first.items())
    for i, ins in enumerate(program):
        for x in uses(ins):
            if x in first:
                last[x] = i
    return [(d, last[v], v) for v, d in first.items()]


def analyze(program, inputs=()):
    ints = intervals(program, inputs)
    events = {}
    for d, e, _ in ints:
        events[d] = events.get(d, 0) + 1
        events[e + 1] = events.get(e + 1, 0) - 1
    cur = peak = 0
    for i in sorted(events):
        cur += events[i]
        if cur > peak:
            peak = cur
    return {"vregs": len(ints), "peak_live": peak}


def rewrite(program, nregs=32, inputs=()):
    """Rename vregs to 0..nregs-1. Raises if the live set does not fit.

    Returns (new_program, registers_used, mapping). The mapping tells the
    caller where an external input (e.g. the nonce) now lives.
    """
    ints = sorted(intervals(program, inputs))
    active = []                 # (last_use, physical)
    mapping = {}
    high = 0
    for d, e, v in ints:
        active = [(ee, r) for ee, r in active if ee >= d]
        used = set(r for _, r in active)
        free = [r for r in range(high) if r not in used]
        if free:
            r = free[0]
        elif high < nregs:
            r = high
            high += 1
        else:
            raise ValueError(
                "register pressure: need %d vregs, have %d; live set does not "
                "fit (spilling not implemented)" % (high + 1, nregs))
        mapping[v] = r
        active.append((e, r))

    out = []
    for ins in program:
        dst = mapping.get(ins.dst, ins.dst)
        a = mapping.get(ins.a, ins.a)
        b = mapping.get(ins.b, ins.b)
        imm = ins.imm
        if ins.op in (VSEL, VSELM) and isinstance(imm, int):
            imm = mapping.get(imm, imm)
        out.append(Insn(ins.op, dst, a, b, imm, ins.note))
    return out, high, mapping


def _demo():
    # a=3, b=5 as constants; d = (a+b)^a. Peak 3, fits in 3.
    prog = [
        Insn("bconst", 0, imm=3),
        Insn("bconst", 1, imm=5),
        Insn("vadd", 2, 0, 1),
        Insn("vxor", 3, 2, 0),
        Insn(HALT),
    ]
    print("synthetic:", analyze(prog))
    out, n, mapping = rewrite(prog, 4)
    print("rewrite uses", n, "regs; mapping", mapping)


if __name__ == "__main__":
    _demo()
