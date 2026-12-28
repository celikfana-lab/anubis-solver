#!/usr/bin/env python3
import hashlib, struct, sys
challenge=bytes.fromhex(sys.argv[2] if len(sys.argv)>2 else '9f3c1a7b24d5e8061c2b3a495867f0e1d2c3b4a5968778695a4b3c2d1e0f1a2b')
lanes=1024; base=int(sys.argv[3],0) if len(sys.argv)>3 else 0
raw=open(sys.argv[1],'rb').read()
print('out bytes',len(raw))
digs=[]
for lane in range(lanes):
    n=base+lane
    use_le = challenge[-1] >= 0x80
    nb=(n & 0xffffffff).to_bytes(4,'little' if use_le else 'big')
    digs.append(hashlib.sha256(challenge+nb).digest())
exp=[[int.from_bytes(digs[l][4*j:4*j+4],'big') for l in range(lanes)] for j in range(8)]
for endian in ('<','>'):
    vals=list(struct.unpack(endian+'%dI'%(len(raw)//4), raw))
    print('endian',endian,'chunks',len(vals)//lanes)
    for c in range(min(8,len(vals)//lanes)):
        chunk=vals[c*lanes:(c+1)*lanes]
        hit=[]
        for j in range(8):
            if chunk==exp[j]: hit.append(j)
        print(' chunk',c,'matches digest word(s)',hit,'first3',chunk[:3])
