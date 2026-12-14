"""Lab 2, Task 1: isolate the admin's PC with TCP timestamps and SYN signature.

Usage: python3 task1_nat.py capture-8.pcap   (requires: pip install dpkt)
"""
import re
import sys

import dpkt

connections, current = [], {}
with open(sys.argv[1], "rb") as f:
    for ts, frame in dpkt.pcap.UniversalReader(f):
        ip = dpkt.ethernet.Ethernet(frame).data
        tcp = ip.data
        if tcp.dport != 80:
            continue
        options = dpkt.tcp.parse_opts(tcp.opts)
        values = dict(options)
        if tcp.flags == dpkt.tcp.TH_SYN:
            signature = (ip.ttl, tcp.win,
                         int.from_bytes(values.get(2, b""), "big"),  # MSS
                         int.from_bytes(values.get(3, b""), "big"),  # window scale
                         tuple(kind for kind, _ in options))
            tsval = int.from_bytes(values[8][:4], "big") if 8 in values else None
            current[tcp.sport] = dict(time=ts, tsval=tsval, syn=signature, data=b"")
            connections.append(current[tcp.sport])
        current[tcp.sport]["data"] += tcp.data

anchor = next(c for c in connections if b"POST /admin/login" in c["data"])

# Technique 1: all connections of one PC lie on the same line TSval(t).
# 1000 Hz was found by searching the rate that puts most SYNs on the anchor's line.
HZ = 1000
by_clock = [c for c in connections if c["tsval"] is not None
            and abs(c["tsval"] - anchor["tsval"] - HZ * (c["time"] - anchor["time"])) < HZ / 2]

# Technique 2 (cross-check): same SYN signature as the anchor.
by_syn = [c for c in connections if c["syn"] == anchor["syn"]]
assert by_clock == by_syn, "the two techniques disagree"

pieces = {}
for c in by_clock:
    for n, value in re.findall(rb"X-Trace: ([1-8])-([0-9a-f]{6})", c["data"]):
        pieces[int(n)] = value.decode()

print(f"{len(by_clock)} connections, SYN signature {anchor['syn']}")
print("netsec{%s}" % "".join(pieces[n] for n in range(1, 9)))
