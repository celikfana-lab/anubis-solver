#!/usr/bin/env python3
"""Patch an existing vxc donor executable with the SHA-256 kernel body.

Keeps the donor's container/hashes and bundle count.  The kernel is placed
immediately before a preserved tail (stores and their address setup), and the
tail's vector_store source_vreg fields are remapped to digest words v0..v7.
"""
import argparse, os, sys
HERE=os.path.dirname(os.path.abspath(__file__))
for cand in (HERE, os.path.join(os.path.dirname(HERE),'src','google','tpu','asm'), os.path.abspath('src/google/tpu/asm')):
    if os.path.exists(os.path.join(cand,'vxc_codec.py')):
        sys.path.insert(0,cand); break
from vxc_codec import VxcRuntime, decode_body, encode_body, extract_body, write_patched

def copy_bundle(dst_prog, b):
    nb=dst_prog.bundles.add(); nb.CopyFrom(b); return nb

def make_prog_bundles(rt, asm):
    p=decode_body(rt, rt.assemble(asm))
    return list(p.bundles)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--donor', required=True)
    ap.add_argument('--kernel', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--tail-start', type=int, default=None,
                    help='first donor bundle index to preserve verbatim (default: first store)')
    ap.add_argument('--keep-prefix', type=int, default=0,
                    help='number of donor bundles at the start to preserve verbatim')
    ap.add_argument('--map', default=None,
                    help='comma-separated digest-word vreg for each tail vector_store, in order (default 0..7)')
    ap.add_argument('--base', type=lambda s:int(s,0), default=0,
                    help='hardcoded base nonce (default 0)')
    ap.add_argument('--repeat', type=int, default=1, help='number of back-to-back kernel copies (throughput test)')
    ap.add_argument('--list', action='store_true')
    a=ap.parse_args()
    rt=VxcRuntime()
    donor_body=extract_body(a.donor)
    donor=decode_body(rt, donor_body)
    kernel=decode_body(rt, open(a.kernel,'rb').read())
    n=len(donor.bundles); k=len(kernel.bundles)
    stores=[i for i,b in enumerate(donor.bundles) if b.HasField('vector_store')]
    loads=[]
    for i,b in enumerate(donor.bundles):
        if any(b.HasField(f'vector_load_{j}') for j in range(3)):
            loads.append(i)
    print('donor records',n,'kernel bundles',k,'stores',stores)
    print('load records',len(loads),'first',loads[:10],'last',loads[-10:])
    if a.tail_start is None:
        if not stores:
            raise SystemExit('no vector_store in donor; pass --tail-start')
        tail_start=min(stores)
    else:
        tail_start=a.tail_start
    if any(i < tail_start for i in stores):
        raise SystemExit(f'store before tail_start {tail_start}: {[i for i in stores if i<tail_start]}')
    if a.list:
        for i in stores:
            b=donor.bundles[i]
            print('STORE',i,str(b.vector_store).replace('\n',' '))
    # base move bundle + filler bundle
    base_asm = (f'va0.vector_move dest=31 y_src=VECTOR_Y_IMM1_IMM0; '
                f'imm imm_0={a.base & 0xffff} imm_1={(a.base>>16)&0xffff}\n')
    base_bundles=make_prog_bundles(rt, base_asm)
    if len(base_bundles)!=1: raise SystemExit('base bundle count != 1')
    filler_bundles=make_prog_bundles(rt, 'va0.vector_move dest=31 y_src=VECTOR_Y_VREG y_vreg=31\n')
    if len(filler_bundles)!=1: raise SystemExit('filler bundle count != 1')
    one_kernel=[base_bundles[0]]+list(kernel.bundles)
    full_kernel=[]
    for r in range(a.repeat):
        if r:
            # two-cycle gap between copies covers WAW/writeback of v0..v7
            full_kernel.extend([filler_bundles[0], filler_bundles[0]])
        full_kernel.extend(one_kernel)
    klen=len(full_kernel)
    start=tail_start-klen
    if start < a.keep_prefix:
        raise SystemExit(f'kernel ({klen}) does not fit between keep_prefix={a.keep_prefix} and tail_start={tail_start}')
    new_prog=rt.Program()
    # preserve donor prefix
    for i in range(a.keep_prefix):
        copy_bundle(new_prog, donor.bundles[i])
    # fill gap with harmless v31=v31 moves
    for i in range(a.keep_prefix, start):
        copy_bundle(new_prog, filler_bundles[0])
    # kernel
    for b in full_kernel:
        copy_bundle(new_prog, b)
    # tail; remap stores
    if a.map:
        mapping=[int(x,0) for x in a.map.split(',')]
    else:
        mapping=list(range(len(stores)))
    if len(mapping)!=len(stores):
        raise SystemExit(f'map length {len(mapping)} != stores {len(stores)}')
    mi=0
    for i in range(tail_start, n):
        b=donor.bundles[i]
        nb=copy_bundle(new_prog, b)
        if b.HasField('vector_store'):
            inst=b.vector_store.WhichOneof('inst')
            getattr(nb.vector_store, inst).source_vreg=mapping[mi]
            print('remap donor store',i,'inst',inst,'-> v%d'%mapping[mi])
            mi+=1
    if len(new_prog.bundles)!=n:
        raise SystemExit('internal bundle count mismatch')
    new_body=encode_body(rt,new_prog)
    if len(new_body)!=len(donor_body):
        raise SystemExit('encoded body length mismatch')
    write_patched(a.donor,new_body,a.out)
    print('wrote',a.out,'records',len(new_body)//64,'body bytes',len(new_body),'repeat',a.repeat)
if __name__=='__main__': main()
