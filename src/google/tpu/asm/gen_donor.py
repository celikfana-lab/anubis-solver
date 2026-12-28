#!/usr/bin/env python3
"""Generate StableHLO donors with the same signature:
     @main(%n: tensor<i32>) -> tensor<8192xi32>
small: iota + base (for layout)
large: long non-foldable chain (for a body big enough to patch our vxc kernel in)
"""
import argparse
N = 8192

def iota(lanes=N):
    return f"""module {{
  func.func @main(%n: tensor<i32>) -> tensor<{lanes}xi32> {{
    %lane = stablehlo.iota dim = 0 : tensor<{lanes}xi32>
    %base = stablehlo.broadcast_in_dim %n, dims = [] : (tensor<i32>) -> tensor<{lanes}xi32>
    %v = stablehlo.add %lane, %base : tensor<{lanes}xi32>
    return %v : tensor<{lanes}xi32>
  }}
}}
"""

def large(lanes=N, steps=500):
    out = []
    out.append("module {")
    out.append(f"  func.func @main(%n: tensor<i32>) -> tensor<{lanes}xi32> {{")
    out.append(f"    %v0 = stablehlo.broadcast_in_dim %n, dims = [] : (tensor<i32>) -> tensor<{lanes}xi32>")
    v = "%v0"
    for i in range(steps):
        c1 = (0x9E3779B9 * (i + 1) + 0x12345) & 0xFFFFFFFF
        if c1 >= 0x80000000: c1 -= 0x100000000
        c2 = (0x85EBCA6B * (i + 3) + 0x54321) & 0xFFFFFFFF
        if c2 >= 0x80000000: c2 -= 0x100000000
        out.append(f"    %c1_{i} = stablehlo.constant dense<{c1}> : tensor<i32>")
        out.append(f"    %cb1_{i} = stablehlo.broadcast_in_dim %c1_{i}, dims = [] : (tensor<i32>) -> tensor<{lanes}xi32>")
        x = f"%x_{i}"
        out.append(f"    {x} = stablehlo.xor {v}, %cb1_{i} : tensor<{lanes}xi32>")
        out.append(f"    %c2_{i} = stablehlo.constant dense<{c2}> : tensor<i32>")
        out.append(f"    %cb2_{i} = stablehlo.broadcast_in_dim %c2_{i}, dims = [] : (tensor<i32>) -> tensor<{lanes}xi32>")
        y = f"%y_{i}"
        out.append(f"    {y} = stablehlo.add {x}, %cb2_{i} : tensor<{lanes}xi32>")
        v = y
    out.append(f"    return {v} : tensor<{lanes}xi32>")
    out.append("  }")
    out.append("}")
    return "\n".join(out) + "\n"

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('kind', choices=['small','large'])
    ap.add_argument('-o','--out', required=True)
    ap.add_argument('--steps', type=int, default=500)
    a = ap.parse_args()
    open(a.out,'w').write(iota() if a.kind=='small' else large(steps=a.steps))
    print('wrote', a.out)
