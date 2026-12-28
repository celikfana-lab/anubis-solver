#!/usr/bin/env python3
"""Compact analyzer for a raw vxc body file (64-byte records)."""
import sys, os, argparse
HERE=os.path.dirname(os.path.abspath(__file__))
for cand in (HERE, os.path.join(os.path.dirname(HERE),'src','google','tpu','asm'), os.path.abspath('src/google/tpu/asm')):
    if os.path.exists(os.path.join(cand,'vxc_codec.py')):
        sys.path.insert(0, cand); break
from vxc_codec import VxcRuntime, decode_body

def desc_bundle(b):
    parts=[]
    for i in range(4):
        s=f'vector_alu_{i}'
        if b.HasField(s):
            m=getattr(b,s); inst=m.WhichOneof('inst') or '?'
            d=getattr(m,inst)
            attrs=[]
            for f in ('dest','x','y_vreg','y_src','y_imm','y_scalar'):
                if hasattr(d,f):
                    try:
                        v=getattr(d,f)
                        if v not in (0,None,''): attrs.append(f'{f}={v}')
                    except Exception: pass
            attrs.append(f'inst={inst}')
            parts.append(f'va{i}('+','.join(attrs)+')')
    for i in range(3):
        s=f'vector_load_{i}'
        if b.HasField(s):
            m=getattr(b,s); inst=m.WhichOneof('inst') or '?'
            d=getattr(m,inst)
            attrs=[]
            for f in ('dest_vreg','source_vreg','stride','offset','base_address','sublane_mask','operand','vmsk'):
                if hasattr(d,f):
                    try: attrs.append(f'{f}={getattr(d,f)}')
                    except Exception: pass
            parts.append(f'vl{i}(inst={inst} ' + ' '.join(attrs)+')')
    if b.HasField('vector_store'):
        m=b.vector_store; inst=m.WhichOneof('inst') or '?'
        d=getattr(m,inst); attrs=[]
        for f in ('source_vreg','stride','offset','base_address','sublane_mask'):
            if hasattr(d,f):
                try: attrs.append(f'{f}={getattr(d,f)}')
                except Exception: pass
        parts.append(f'vst(inst={inst} ' + ' '.join(attrs)+')')
    if b.HasField('scalar_alu'):
        m=b.scalar_alu
        for i in (0,1):
            s=f'scalar_alu_{i}'
            if m.HasField(s):
                a=getattr(m,s); inst=a.WhichOneof('inst') if False else ''
                parts.append(f'sa{i}({a})')
    if b.HasField('dma'):
        parts.append('dma')
    if b.HasField('immediates'):
        im=b.immediates
        parts.append('imm('+','.join(f'{n}={getattr(im,n)}' for n in ('imm_0','imm_1','imm_2','imm_3','imm_4','imm_5'))+')')
    if b.HasField('vector_scalar'):
        vs=b.vector_scalar; parts.append(f'vs({vs.vs0},{vs.vs1},{vs.vs2},{vs.vs3})')
    return '; '.join(parts)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('body')
    ap.add_argument('--out')
    ap.add_argument('--range', nargs=2, type=int)
    ap.add_argument('--runs', action='store_true')
    a=ap.parse_args()
    rt=VxcRuntime(); data=open(a.body,'rb').read(); prog=decode_body(rt,data)
    lines=[]
    for i,b in enumerate(prog.bundles):
        lines.append(f'{i:5d}: {desc_bundle(b)}')
    text='\n'.join(lines)+'\n'
    if a.out: open(a.out,'w').write(text)
    if a.range:
        for ln in lines[a.range[0]:a.range[1]]: print(ln)
    elif not a.out:
        print(text)
    if a.runs:
        # group consecutive bundles by whether they have store/load/scalar/non-alu
        def kind(b):
            k=[]
            if any(b.HasField(f'vector_load_{i}') for i in range(3)): k.append('load')
            if b.HasField('vector_store'): k.append('store')
            if b.HasField('scalar_alu') or b.HasField('dma'): k.append('scalar')
            if not k: k=['alu/other']
            return '+'.join(k)
        ks=[kind(b) for b in prog.bundles]
        start=0
        for i in range(1,len(ks)+1):
            if i==len(ks) or ks[i]!=ks[start]:
                print(f'{start:5d}..{i-1:5d} ({i-start:4d}) {ks[start]}')
                start=i
if __name__=='__main__': main()
