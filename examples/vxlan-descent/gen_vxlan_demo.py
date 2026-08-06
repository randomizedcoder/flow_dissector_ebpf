#!/usr/bin/env python3
# Generate the VXLAN inner-flow-descent demo pcap.
#
# Fixed OUTER 5-tuple (one VTEP pair, fixed outer UDP sport) — the reordering
# scenario: without descent every packet hashes identically. VARYING inner
# flows. Feed the result to parity_test -D and count distinct keys: the in-tree
# BPF dissector yields 1 (outer), fast_flow_vxlan yields N (inner). See README.
#
#   python3 gen_vxlan_demo.py [output.pcap]
import os, sys
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

def vxh(vni): return bytes([0x08,0,0,0]) + (vni<<8).to_bytes(4,"big")

out = sys.argv[1] if len(sys.argv) > 1 else \
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "vxlan-demo.pcap")
pkts=[]
N=1000
for i in range(N):
    inner = Ether()/IP(src=f"10.{(i>>8)&0xff}.{i&0xff}.1",
                       dst=f"10.{(i>>8)&0xff}.{i&0xff}.2")/TCP(sport=1024+(i%50000),dport=80)
    p = Ether(dst="f8:f2:1e:38:ab:80")/IP(src="192.0.2.1",dst="192.0.2.2")/UDP(sport=12345,dport=4789)/Raw(vxh(100)+bytes(inner))
    pkts.append(p)
wrpcap(out, pkts)
print(f"wrote {out} : {N} pkts, fixed outer 192.0.2.1:12345->192.0.2.2:4789, {N} distinct inner flows")
