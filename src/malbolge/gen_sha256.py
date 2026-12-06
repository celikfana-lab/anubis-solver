#!/usr/bin/env python3
"""Generate sha256.c, the SHA-256 implementation in the Malbolge20 C subset.

The subset has no bitwise operators, no multiplication/division/modulo and no
32-bit type, so the generator also emits the round constants and IV in
little-endian byte order; the algorithm itself is written against a 256-entry
DIV2/BIT0 table and 4-byte limbs.  Run this file to regenerate sha256.c.
"""
K_HEX = """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
"""
IV_HEX = """
6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19
"""

def bytes_le(hex_words):
    out = []
    for word in hex_words.split():
        v = int(word, 16)
        out += [v & 255, (v >> 8) & 255, (v >> 16) & 255, (v >> 24) & 255]
    return out

TEMPLATE = r"""int G[4096];
int DIV2[256];
int BIT0[256];

int mul(int a,int b){ int r; r=0; while(b>0){ r=r+a; b=b-1; } return r; }
int and8(int a,int b){ int r; int i; int ba; int bb; r=0; i=0;
  while(i<8){ ba=0; if(a>=128){ ba=1; a=a-128; } a=a+a;
    bb=0; if(b>=128){ bb=1; b=b-128; } b=b+b;
    if(ba==1 && bb==1){ r=r+1; } if(i<7){ r=r+r; } i=i+1; }
  return r; }
int or8(int a,int b){ return a+b-and8(a,b); }
int xor8(int a,int b){ int r; int i; int ba; int bb; r=0; i=0;
  while(i<8){ ba=0; if(a>=128){ ba=1; a=a-128; } a=a+a;
    bb=0; if(b>=128){ bb=1; b=b-128; } b=b+b;
    if(ba!=bb){ r=r+1; } if(i<7){ r=r+r; } i=i+1; }
  return r; }
int shr8(int b,int r){ while(r>0){ b=DIV2[b]; r=r-1; } return b; }
int shl8(int b,int r){ while(r>0){ b=b+b; if(b>=256){ b=b-256; } r=r-1; } return b; }

int add4(int d,int a,int b){ int i; int t; int c; i=0; c=0;
  while(i<4){ t=G[a+i]+G[b+i]+c; c=0; if(t>=256){ t=t-256; c=1; } G[d+i]=t; i=i+1; }
  return 0; }
int xor4(int d,int a,int b){ int i; i=0; while(i<4){ G[d+i]=xor8(G[a+i],G[b+i]); i=i+1; } return 0; }
int and4(int d,int a,int b){ int i; i=0; while(i<4){ G[d+i]=and8(G[a+i],G[b+i]); i=i+1; } return 0; }
int or4(int d,int a,int b){ int i; i=0; while(i<4){ G[d+i]=or8(G[a+i],G[b+i]); i=i+1; } return 0; }
int not4(int d,int a){ int i; i=0; while(i<4){ G[d+i]=255-G[a+i]; i=i+1; } return 0; }
int copy4(int d,int a){ int i; i=0; while(i<4){ G[d+i]=G[a+i]; i=i+1; } return 0; }

int shr32(int d,int a,int full,int rem){ int i; int src; int b; int hi; i=0;
  while(i<4){ src=i+full; b=0; if(src<4){ b=G[a+src]; }
    if(rem>0){ hi=0; if(src+1<4){ hi=G[a+src+1]; } b=or8(shr8(b,rem),shl8(hi,8-rem)); }
    G[d+i]=b; i=i+1; }
  return 0; }
int shl32(int d,int a,int full,int rem){ int i; int src; int b; int lo; i=0;
  while(i<4){ b=0; if(i>=full){ src=i-full; b=G[a+src];
    if(rem>0){ lo=0; if(src>=1){ lo=G[a+src-1]; } b=or8(shl8(b,rem),shr8(lo,8-rem)); } }
    G[d+i]=b; i=i+1; }
  return 0; }
int rotr(int d,int a,int sf,int sr,int lf,int lr){
  shr32(1200,a,sf,sr); shl32(1204,a,lf,lr); return or4(d,1200,1204); }

int sigma0(int d,int a){ rotr(1208,a,0,7,3,1); rotr(1212,a,2,2,1,6); shr32(1216,a,0,3);
  xor4(1208,1208,1212); return xor4(d,1208,1216); }
int sigma1(int d,int a){ rotr(1208,a,2,1,1,7); rotr(1212,a,2,3,1,5); shr32(1216,a,1,2);
  xor4(1208,1208,1212); return xor4(d,1208,1216); }
int bsig0(int d,int a){ rotr(1208,a,0,2,3,6); rotr(1212,a,1,5,2,3); rotr(1216,a,2,6,1,2);
  xor4(1208,1208,1212); return xor4(d,1208,1216); }
int bsig1(int d,int a){ rotr(1208,a,0,6,3,2); rotr(1212,a,1,3,2,5); rotr(1216,a,3,1,0,7);
  xor4(1208,1208,1212); return xor4(d,1208,1216); }
int ch(int d,int e,int f,int g){ and4(1220,e,f); not4(1224,e); and4(1224,1224,g); return xor4(d,1220,1224); }
int maj(int d,int a,int b,int c){ and4(1230,a,b); and4(1234,a,c); and4(1238,b,c);
  xor4(1230,1230,1234); return xor4(d,1230,1238); }
int hexc(int v){ if(v<10){ return 48+v; } return 87+v; }

int main(){ int i; int j; int t; int n; int c; int b; int nblocks; int blk; int bitlen; int hi; int lo; int end; int w4; int bo; int t4;
  i=0; while(i<256){ j=0; c=i; while(c>=2){ c=c-2; j=j+1; } DIV2[i]=j; BIT0[i]=c; i=i+1; }
  G[384]=152;
  G[385]=47;
  G[386]=138;
  G[387]=66;
  G[388]=145;
  G[389]=68;
  G[390]=55;
  G[391]=113;
  G[392]=207;
  G[393]=251;
  G[394]=192;
  G[395]=181;
  G[396]=165;
  G[397]=219;
  G[398]=181;
  G[399]=233;
  G[400]=91;
  G[401]=194;
  G[402]=86;
  G[403]=57;
  G[404]=241;
  G[405]=17;
  G[406]=241;
  G[407]=89;
  G[408]=164;
  G[409]=130;
  G[410]=63;
  G[411]=146;
  G[412]=213;
  G[413]=94;
  G[414]=28;
  G[415]=171;
  G[416]=152;
  G[417]=170;
  G[418]=7;
  G[419]=216;
  G[420]=1;
  G[421]=91;
  G[422]=131;
  G[423]=18;
  G[424]=190;
  G[425]=133;
  G[426]=49;
  G[427]=36;
  G[428]=195;
  G[429]=125;
  G[430]=12;
  G[431]=85;
  G[432]=116;
  G[433]=93;
  G[434]=190;
  G[435]=114;
  G[436]=254;
  G[437]=177;
  G[438]=222;
  G[439]=128;
  G[440]=167;
  G[441]=6;
  G[442]=220;
  G[443]=155;
  G[444]=116;
  G[445]=241;
  G[446]=155;
  G[447]=193;
  G[448]=193;
  G[449]=105;
  G[450]=155;
  G[451]=228;
  G[452]=134;
  G[453]=71;
  G[454]=190;
  G[455]=239;
  G[456]=198;
  G[457]=157;
  G[458]=193;
  G[459]=15;
  G[460]=204;
  G[461]=161;
  G[462]=12;
  G[463]=36;
  G[464]=111;
  G[465]=44;
  G[466]=233;
  G[467]=45;
  G[468]=170;
  G[469]=132;
  G[470]=116;
  G[471]=74;
  G[472]=220;
  G[473]=169;
  G[474]=176;
  G[475]=92;
  G[476]=218;
  G[477]=136;
  G[478]=249;
  G[479]=118;
  G[480]=82;
  G[481]=81;
  G[482]=62;
  G[483]=152;
  G[484]=109;
  G[485]=198;
  G[486]=49;
  G[487]=168;
  G[488]=200;
  G[489]=39;
  G[490]=3;
  G[491]=176;
  G[492]=199;
  G[493]=127;
  G[494]=89;
  G[495]=191;
  G[496]=243;
  G[497]=11;
  G[498]=224;
  G[499]=198;
  G[500]=71;
  G[501]=145;
  G[502]=167;
  G[503]=213;
  G[504]=81;
  G[505]=99;
  G[506]=202;
  G[507]=6;
  G[508]=103;
  G[509]=41;
  G[510]=41;
  G[511]=20;
  G[512]=133;
  G[513]=10;
  G[514]=183;
  G[515]=39;
  G[516]=56;
  G[517]=33;
  G[518]=27;
  G[519]=46;
  G[520]=252;
  G[521]=109;
  G[522]=44;
  G[523]=77;
  G[524]=19;
  G[525]=13;
  G[526]=56;
  G[527]=83;
  G[528]=84;
  G[529]=115;
  G[530]=10;
  G[531]=101;
  G[532]=187;
  G[533]=10;
  G[534]=106;
  G[535]=118;
  G[536]=46;
  G[537]=201;
  G[538]=194;
  G[539]=129;
  G[540]=133;
  G[541]=44;
  G[542]=114;
  G[543]=146;
  G[544]=161;
  G[545]=232;
  G[546]=191;
  G[547]=162;
  G[548]=75;
  G[549]=102;
  G[550]=26;
  G[551]=168;
  G[552]=112;
  G[553]=139;
  G[554]=75;
  G[555]=194;
  G[556]=163;
  G[557]=81;
  G[558]=108;
  G[559]=199;
  G[560]=25;
  G[561]=232;
  G[562]=146;
  G[563]=209;
  G[564]=36;
  G[565]=6;
  G[566]=153;
  G[567]=214;
  G[568]=133;
  G[569]=53;
  G[570]=14;
  G[571]=244;
  G[572]=112;
  G[573]=160;
  G[574]=106;
  G[575]=16;
  G[576]=22;
  G[577]=193;
  G[578]=164;
  G[579]=25;
  G[580]=8;
  G[581]=108;
  G[582]=55;
  G[583]=30;
  G[584]=76;
  G[585]=119;
  G[586]=72;
  G[587]=39;
  G[588]=181;
  G[589]=188;
  G[590]=176;
  G[591]=52;
  G[592]=179;
  G[593]=12;
  G[594]=28;
  G[595]=57;
  G[596]=74;
  G[597]=170;
  G[598]=216;
  G[599]=78;
  G[600]=79;
  G[601]=202;
  G[602]=156;
  G[603]=91;
  G[604]=243;
  G[605]=111;
  G[606]=46;
  G[607]=104;
  G[608]=238;
  G[609]=130;
  G[610]=143;
  G[611]=116;
  G[612]=111;
  G[613]=99;
  G[614]=165;
  G[615]=120;
  G[616]=20;
  G[617]=120;
  G[618]=200;
  G[619]=132;
  G[620]=8;
  G[621]=2;
  G[622]=199;
  G[623]=140;
  G[624]=250;
  G[625]=255;
  G[626]=190;
  G[627]=144;
  G[628]=235;
  G[629]=108;
  G[630]=80;
  G[631]=164;
  G[632]=247;
  G[633]=163;
  G[634]=249;
  G[635]=190;
  G[636]=242;
  G[637]=120;
  G[638]=113;
  G[639]=198;
  G[256]=103;
  G[257]=230;
  G[258]=9;
  G[259]=106;
  G[260]=133;
  G[261]=174;
  G[262]=103;
  G[263]=187;
  G[264]=114;
  G[265]=243;
  G[266]=110;
  G[267]=60;
  G[268]=58;
  G[269]=245;
  G[270]=79;
  G[271]=165;
  G[272]=127;
  G[273]=82;
  G[274]=14;
  G[275]=81;
  G[276]=140;
  G[277]=104;
  G[278]=5;
  G[279]=155;
  G[280]=171;
  G[281]=217;
  G[282]=131;
  G[283]=31;
  G[284]=25;
  G[285]=205;
  G[286]=224;
  G[287]=91;
  n=0; c=getchar(); while(c!=59049){ if(n<1024){ G[2048+n]=c; n=n+1; } c=getchar(); }
  bitlen=n+n; bitlen=bitlen+bitlen; bitlen=bitlen+bitlen;
  hi=0; lo=bitlen; while(lo>=256){ lo=lo-256; hi=hi+1; }
  nblocks=0; i=0; while(i<n+9){ nblocks=nblocks+1; i=i+64; }
  G[2048+n]=128;
  end=0; i=0; while(i<nblocks){ end=end+64; i=i+1; }
  i=n+1; while(i<end){ G[2048+i]=0; i=i+1; }
  G[2048+end-8]=0; G[2048+end-7]=0; G[2048+end-6]=0; G[2048+end-5]=0; G[2048+end-4]=0; G[2048+end-3]=0; G[2048+end-2]=hi; G[2048+end-1]=lo;
  blk=0; while(blk<nblocks){
    i=0; while(i<16){ w4=mul(i,4); bo=mul(blk,64)+w4; G[w4+0]=G[2048+bo+3]; G[w4+1]=G[2048+bo+2]; G[w4+2]=G[2048+bo+1]; G[w4+3]=G[2048+bo+0]; i=i+1; }
    i=0; while(i<8){ copy4(288+mul(i,4),256+mul(i,4)); i=i+1; }
    t=0; while(t<64){
      if(t>=16){ t4=mul(t,4); sigma1(328,t4-8); sigma0(332,t4-60);
        add4(336,328,t4-28); add4(336,336,332); add4(t4,336,t4-64); }
      t4=mul(t,4);
      bsig1(328,304); ch(332,304,308,312);
      add4(320,316,328); add4(320,320,332); add4(320,320,384+t4); add4(320,320,t4);
      bsig0(336,288); maj(340,288,292,296); add4(324,336,340);
      copy4(316,312); copy4(312,308); copy4(308,304); add4(304,300,320);
      copy4(300,296); copy4(296,292); copy4(292,288); add4(288,320,324);
      t=t+1; }
    i=0; while(i<8){ add4(256+mul(i,4),256+mul(i,4),288+mul(i,4)); i=i+1; }
    blk=blk+1; }
  i=0; while(i<8){ j=0; while(j<4){ b=G[256+mul(i,4)+3-j]; hi=0; lo=b; while(lo>=16){ lo=lo-16; hi=hi+1; }
      putchar(hexc(hi)); putchar(hexc(lo)); j=j+1; } i=i+1; }
  putchar(10); return 0; }
"""

def main():
    k = bytes_le(K_HEX)
    iv = bytes_le(IV_HEX)
    ks = "".join(f"  G[{384+i}]={v};\n" for i, v in enumerate(k))
    ivs = "".join(f"  G[{256+i}]={v};\n" for i, v in enumerate(iv))
    src = TEMPLATE.replace("@@K@@", ks).replace("@@IV@@", ivs)
    open("sha256.c", "w").write(src)
    print(f"wrote sha256.c ({len(src)} bytes, {len(k)} K bytes, {len(iv)} IV bytes)")

if __name__ == "__main__":
    main()
