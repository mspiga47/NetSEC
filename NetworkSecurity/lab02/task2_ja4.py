"""Lab 2, Task 2: find the malware connections with JA4.

Usage: python3 task2_ja4.py capture-8-6.pcap   (requires: pip install dpkt)
"""
import hashlib
import struct
import sys

import dpkt

S = {}
with open(sys.argv[1], "rb") as f:
    for ts, frame in dpkt.pcap.UniversalReader(f):
        ip = dpkt.ethernet.Ethernet(frame).data
        t = ip.data
        if t.dport != 443:
            continue
        k = (ip.src, t.sport)
        if t.flags == dpkt.tcp.TH_SYN:
            S[k] = dict(t0=ts, seg={}, src=ip.src)
        if t.data:
            S[k]["seg"][t.seq] = t.data

G=lambda v:(v&0x0f0f)==0x0a0a and v>>8==v&255
u16=lambda b:[struct.unpack('>H',b[i:i+2])[0] for i in range(0,len(b),2)]
H=lambda s:hashlib.sha256(s.encode()).hexdigest()[:12]
def hello(s):
    raw=b''.join(v for _,v in sorted(s['seg'].items()))
    hs=b''
    while len(raw)>=5 and raw[0]==22:
        n=u16(raw[3:5])[0];hs+=raw[5:5+n];raw=raw[5+n:]
    assert hs[0]==1; n=int.from_bytes(hs[1:4],'big');b=hs[4:4+n];assert len(b)==n
    ver=u16(b[:2])[0];i=34;i+=1+b[i];l=u16(b[i:i+2])[0];cs=[c for c in u16(b[i+2:i+2+l]) if not G(c)];i+=2+l;i+=1+b[i];i+=2
    ex=[];sni=alpn=None;sig=[]
    while i<len(b):
        e,l=u16(b[i:i+4]);d=b[i+4:i+4+l];i+=4+l
        if G(e):continue
        ex.append(e)
        if e==0:sni=d[5:].decode()
        if e==16:alpn=d[3:3+d[2]].decode()
        if e==13:sig=u16(d[2:])
        if e==43:ver=max(v for v in u16(d[1:]) if not G(v))
    a='t%s%s%02d%02d%s'%({0x304:'13',0x303:'12',0x302:'11',0x301:'10'}[ver],'d' if 0 in ex else 'i',min(len(cs),99),min(len(ex),99),alpn[0]+alpn[-1] if alpn else '00')
    j=a+'_'+H(','.join('%04x'%c for c in sorted(cs)))+'_'+H(','.join('%04x'%e for e in sorted(ex) if e not in(0,16))+('_'+','.join('%04x'%x for x in sig) if sig else ''))
    return j,sni
R=[]
for s in sorted(S.values(),key=lambda s:s['t0']):
    j,sni=hello(s);R.append((s['t0'],s['src'],j,sni))

reference = next(r for r in R if r[3] and r[3].endswith("syncbridge.example"))
malware = [r for r in R if r[2] == reference[2]]
print("JA4:", reference[2])
for t0, src, _, sni in malware:
    print(f"{t0 - R[0][0]:8.1f}s  {'.'.join(map(str, src))}  {sni}")
print("netsec{%s}" % "".join(sni.split(".")[0] for *_, sni in malware))
