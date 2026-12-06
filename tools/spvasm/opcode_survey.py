#!/usr/bin/env python3
"""Inventory every SPIR-V opcode and report which ones these kernels use.

Produces docs/vulkan-spirv-opcodes.md from the SPIR-V grammar plus the
assembled blobs in src/vulkan.  The glslang-baseline counts live in
docs/vulkan-spirv-baseline-opcodes.json so the comparison is reproducible
without checking in the old binaries.

    python3 tools/spvasm/opcode_survey.py --write-baseline --baseline-dir DIR
    python3 tools/spvasm/opcode_survey.py
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

KERNELS = ["sha256_comp", "meatrider_comp", "hashx", "argon2id"]
MNEMONIC = re.compile(r"^\s*(?:%\S+\s*=\s*)?(Op[A-Za-z0-9_]+)")
DEFAULT_GRAMMAR = (
    "SPIRV-Tools/external/spirv-headers/include/spirv/unified1/"
    "spirv.core.grammar.json")

NOTES = {
    "OpIAddCarry": "applied: 64-bit add with carry in one instruction (argon2, hashx)",
    "OpISubBorrow": "applied: 64-bit subtract with borrow (hashx)",
    "OpUMulExtended": "applied: 32x32->64 limb multiply for 64-bit high multiply (argon2, hashx)",
    "OpSMulExtended": "rejected: not enough for signed 64x64 high; sign correction stays explicit",
    "OpSwitch": "applied: HashX opcode dispatch replaces the if/else chain",
    "OpSelect": "applied: branch-free carries, digit count, index_alpha, masks",
    "OpPhi": "applied: unrolled SSA merges; loop state in HashX",
    "OpControlBarrier": "applied: explicit workgroup barrier for the Argon2 shared block",
    "OpMemoryBarrier": "applied: WorkgroupMemory/UniformMemory visibility with explicit scope",
    "OpAtomicIAdd": "applied: result-slot reservation, same scope/semantics as the GLSL atomicAdd",
    "OpExtInst": "applied: GLSL.std.450 UMin/UMax for the clamped leading-zero shift",
    "OpIAdd": "applied heavily",
    "OpIMul": "applied heavily (32-bit products and address arithmetic)",
    "OpUDiv": "applied: decimal nonce digits and Argon2 segment size",
    "OpUMod": "applied: decimal nonce digits and Argon2 reference index",
    "OpBitwiseAnd": "applied",
    "OpBitwiseOr": "applied",
    "OpBitwiseXor": "applied",
    "OpNot": "applied (SHA-256 Ch)",
    "OpShiftLeftLogical": "applied",
    "OpShiftRightLogical": "applied",
    "OpULessThan": "applied",
    "OpUGreaterThan": "applied",
    "OpUGreaterThanEqual": "applied",
    "OpIEqual": "applied",
    "OpINotEqual": "applied",
    "OpLogicalAnd": "applied",
    "OpLogicalOr": "applied",
    "OpCompositeConstruct": "applied: uvec2 pairs for 64-bit emulation",
    "OpCompositeExtract": "applied: uvec2/result-struct accessors",
    "OpAccessChain": "applied only where dynamic indexing is unavoidable (HashX registers)",
    "OpLoad": "applied: SSBO/interface reads only; no local-variable traffic in the hot path",
    "OpStore": "applied: SSBO writes only",
    "OpFunction": "applied: fill_block/next_addresses stay functions in Argon2",
    "OpFunctionCall": "applied: Argon2 block fill, not in the SHA-256/HashX hot paths",
    "OpLabel": "required",
    "OpBranch": "required",
    "OpBranchConditional": "applied",
    "OpLoopMerge": "applied: dynamic loops only (HashX interpreter, Argon2 passes/slices)",
    "OpSelectionMerge": "required for every selection",
    "OpVariable": "only the HashX register file and Argon2 loop counters",
    "OpConstant": "applied",
    "OpConstantTrue": "applied (HashX branch-enable state)",
    "OpConstantFalse": "applied",
    "OpTypeInt": "required",
    "OpTypeBool": "required",
    "OpTypeVoid": "required",
    "OpTypeVector": "required",
    "OpTypeArray": "required",
    "OpTypeRuntimeArray": "required for the SSBOs",
    "OpTypeStruct": "required for blocks and the extended-result pairs",
    "OpTypePointer": "required",
    "OpTypeFunction": "required",
    "OpEntryPoint": "required",
    "OpExecutionMode": "required (LocalSize)",
    "OpCapability": "required",
    "OpMemoryModel": "required",
    "OpDecorate": "required",
    "OpMemberDecorate": "required",
    "OpName": "debug only; omitted from the generated assembly",
    "OpLine": "rejected: no source debug info in the release blobs",
    "OpSource": "rejected: no source string in the release blobs",
    "OpUndef": "rejected: every value is defined",
    "OpNop": "rejected: no padding needed",
}


def find_default(*names: str) -> str | None:
    for n in names:
        if os.path.exists(n):
            return n
    return None


def count_spv(dis: str, path: Path) -> Counter:
    text = subprocess.check_output([dis, "--raw-id", str(path)], text=True)
    return Counter(m.group(1) for m in
                   (MNEMONIC.match(line) for line in text.splitlines()) if m)


def group(counts: dict[str, Counter]) -> Counter:
    total: Counter = Counter()
    for c in counts.values():
        total.update(c)
    return total


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--grammar", default=os.environ.get(
        "SPIRV_GRAMMAR",
        find_default(DEFAULT_GRAMMAR,
                     "../SPIRV-Tools/external/spirv-headers/include/spirv/"
                     "unified1/spirv.core.grammar.json") or DEFAULT_GRAMMAR))
    ap.add_argument("--spv-dir", default="src/vulkan")
    ap.add_argument("--baseline-dir", default=None,
                    help="directory with the pre-port glslang .spv files")
    ap.add_argument("--baseline-json",
                    default="docs/vulkan-spirv-baseline-opcodes.json")
    ap.add_argument("--out", default="docs/vulkan-spirv-opcodes.md")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--spirv-dis", default=os.environ.get("SPIRV_DIS", "spirv-dis"))
    args = ap.parse_args()

    grammar = json.loads(Path(args.grammar).read_text())
    ins = grammar["instructions"]
    ins.sort(key=lambda i: i["opcode"])

    new_counts = {k: count_spv(args.spirv_dis, Path(args.spv_dir) / f"{k}.spv")
                  for k in KERNELS}
    new_total = group(new_counts)

    if args.baseline_dir:
        base_counts = {
            k: count_spv(args.spirv_dis, Path(args.baseline_dir) / f"{k}.spv")
            for k in KERNELS}
        base_total = group(base_counts)
        if args.write_baseline:
            Path(args.baseline_json).write_text(json.dumps(
                {"per_kernel": {k: dict(v) for k, v in base_counts.items()},
                 "total": dict(base_total)}, indent=1, sort_keys=True) + "\n")
            print(f"wrote {args.baseline_json}")
    else:
        loaded = json.loads(Path(args.baseline_json).read_text())
        base_counts = {k: Counter(v) for k, v in loaded["per_kernel"].items()}
        base_total = Counter(loaded["total"])
    base_counts.setdefault("total", base_total)

    used_new = {n for n in new_total if n in {i["opname"] for i in ins}}
    used_base = {n for n in base_total if n in {i["opname"] for i in ins}}
    removed = sorted(used_base - used_new)
    added = sorted(used_new - used_base)

    lines = []
    lines.append("# SPIR-V opcode inventory for the Vulkan kernels")
    lines.append("")
    lines.append("Generated by `tools/spvasm/opcode_survey.py` from the SPIR-V")
    lines.append(f"grammar {grammar['major_version']}."
                 f"{grammar['minor_version']}.{grammar['revision']} "
                 f"({len(ins)} core instructions) and the assembled blobs in")
    lines.append("`src/vulkan/`. The `glslang` columns count the original")
    lines.append("glslang-built kernels, `raw asm` counts the hand-written")
    lines.append("assembly in `src/vulkan/spvasm/`.")
    lines.append("")
    lines.append("The four kernels are compute-only, Vulkan 1.1, SPIR-V 1.3.")
    lines.append("No kernel enables a device extension, so the graphics,")
    lines.append("ray-tracing, mesh, video and cooperative-matrix opcode")
    lines.append("families are unreachable here by construction, not by choice.")
    lines.append("")
    lines.append("## Coverage")
    lines.append("")
    lines.append(f"- opcodes in the grammar: **{len(ins)}**")
    lines.append(f"- distinct opcodes used by the glslang kernels: **{len(used_base)}**")
    lines.append(f"- distinct opcodes used by the raw assembly: **{len(used_new)}**")
    lines.append(f"- dropped after the port: {', '.join(f'`{x}`' for x in removed) or 'none'}")
    lines.append(f"- added by the port: {', '.join(f'`{x}`' for x in added) or 'none'}")
    lines.append("")
    lines.append("## Opcodes chosen by the port")
    lines.append("")
    lines.append("| opcode | kernels | why |")
    lines.append("|---|---|---|")
    applied = ["OpIAddCarry", "OpISubBorrow", "OpUMulExtended", "OpSwitch",
               "OpSelect", "OpPhi", "OpControlBarrier", "OpMemoryBarrier",
               "OpAtomicIAdd", "OpExtInst", "OpFunction", "OpFunctionCall"]
    where = {
        "OpIAddCarry": "argon2id, hashx",
        "OpISubBorrow": "hashx",
        "OpUMulExtended": "argon2id, hashx",
        "OpSwitch": "hashx",
        "OpSelect": "sha256, meatrider, hashx, argon2id",
        "OpPhi": "all",
        "OpControlBarrier": "argon2id",
        "OpMemoryBarrier": "argon2id",
        "OpAtomicIAdd": "all",
        "OpExtInst": "sha256, meatrider, argon2id",
        "OpFunction": "argon2id",
        "OpFunctionCall": "argon2id",
    }
    for op in applied:
        lines.append(f"| `{op}` | {where[op]} | {NOTES[op]} |")
    lines.append("")
    lines.append("## Considered and not used")
    lines.append("")
    lines.append("| opcode | reason |")
    lines.append("|---|---|")
    rejected = [
        ("OpBitFieldInsert", "one-instruction funnel shift/rotate sounds attractive, but the "
         "canonical shift+shift+or rotate is what the ISA fusers recognise and it keeps the "
         "rotation amount in a normal SSA value"),
        ("OpBitFieldUExtract", "the digest tests need a *variable-length* high mask; "
         "OpBitFieldUExtract takes constants, and the clamped-shift form is branch-free"),
        ("OpBitReverse", "only whole-word byte reversal is needed (byteswap), which is 4 "
         "shifts and 3 ORs and is clearer than a bit-reverse plus mask"),
        ("OpSMulExtended", "signed 64x64 high multiply still needs the two sign corrections "
         "on top of the unsigned high; the explicit subtract form is exact and portable"),
        ("OpVectorTimesScalar", "no floating-point or vector arithmetic in these kernels"),
        ("OpSubgroupBallotKHR", "no cross-lane cooperation is needed; the workgroup already "
         "splits the block by thread"),
        ("OpAtomicCompareExchange", "the result slots are bump-allocated with OpAtomicIAdd; "
         "CAS buys nothing"),
        ("OpImageRead", "all data is in SSBOs, not images"),
        ("OpCopyMemory", "eliminating function-local arrays made bulk copies unnecessary"),
        ("OpArrayLength", "the host passes the program length in the parameter block"),
        ("OpControlBarrier", "already listed as applied; larger (Device) execution scope would "
         "be slower and is not required"),
        ("OpMemoryBarrier", "applied with Workgroup/Uniform semantics; CrossWorkgroup scope is "
         "not needed because the host synchronises submissions"),
    ]
    for op, why in rejected:
        lines.append(f"| `{op}` | {why} |")
    lines.append("")
    lines.append("## Every opcode in the grammar")
    lines.append("")
    lines.append("`-` means the opcode is not used by any kernel. Opcodes with a")
    lines.append("capability that no kernel declares cannot be emitted into these")
    lines.append("modules without changing the environment (Vulkan 1.1, no")
    lines.append("extensions).")
    lines.append("")
    lines.append("| opcode | instruction | capability | glslang | raw asm | note |")
    lines.append("|---:|---|---|---:|---:|---|")
    for i in ins:
        name = i["opname"]
        caps = i.get("capabilities") or []
        cap = caps[0] if caps else "-"
        b = base_total.get(name, 0)
        n = new_total.get(name, 0)
        note = NOTES.get(name, "")
        lines.append(f"| {i['opcode']} | `{name}` | {cap} | "
                     f"{b if b else '-'} | {n if n else '-'} | {note} |")
    lines.append("")
    lines.append("## Per-kernel totals")
    lines.append("")
    lines.append("| kernel | glslang | raw asm |")
    lines.append("|---|---:|---:|")
    for k in KERNELS:
        lines.append(f"| {k} | {sum(base_counts[k].values())} | "
                     f"{sum(new_counts[k].values())} |")
    lines.append("")
    lines.append("The instruction counts are not directly comparable: the")
    lines.append("glslang output keeps 64-trip loops, local arrays and calls, while")
    lines.append("the raw assembly unrolls the hot paths. What matters is the")
    lines.append("instruction mix (no local load/store traffic in the SHA-256 and")
    lines.append("meatrider bodies, no call per hash, OpSwitch for HashX) and the")
    lines.append("measured rate in `tools/bench_gpu.py`.")
    lines.append("")

    out = Path(args.out)
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {out} ({len(ins)} opcodes, {len(used_new)} used, "
          f"{len(removed)} dropped, {len(added)} added)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
