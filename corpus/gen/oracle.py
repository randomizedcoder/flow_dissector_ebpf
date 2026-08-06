#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# oracle.py — compute the expected flow 5-tuple for every packet in a pcap,
# using scapy as an independent parser, and print it in the exact CSV format
# `parity_test -D` emits:
#
#     <pkt-index>,<src>,<dst>,<ip_proto>,<sport>,<dport>
#
# This is the ground truth the run-pcaps example diffs the eBPF objects'
# output against — the "scapy as oracle" method: a second, independent
# implementation, so agreement is real evidence of correctness.
#
# Crucially the ground truth is OBJECT-AWARE. Each fast_flow_<encap> object
# descends *its own* encapsulation if present and otherwise reports the outer
# eth+IP+L4 flow (a fast-path miss on the encap falls back to the outer). So
# the expected flow depends on which object we're checking:
#
#   --mode none                 eth_ip / vlan / qinq / pppoe / mpls
#       No tunnel descent: the first IP's direct L4. On a VXLAN packet this is
#       the OUTER UDP flow (these objects don't descend UDP tunnels) — which
#       is exactly the hash-collapse a tunnel object is loaded to fix.
#   --mode gre | ipip           descend that IP-protocol tunnel if present
#   --mode vxlan|geneve|gtpu|gue|fou   descend that UDP tunnel (by port) if present
#
# In every mode, if the (chosen) IP's direct payload isn't TCP/UDP/ICMP the
# object can't fast-path it, so nothing is emitted. The example joins on
# packet index and checks only packets the object actually fast-pathed, so a
# superset here is harmless.
#
# Usage:  python3 oracle.py [--mode <mode>] <pcap>     (requires scapy)

import sys

from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP
from scapy.packet import NoPayload

# Tunnel layers scapy doesn't bind by default (so it descends them too).
try:
    from scapy.layers.vxlan import VXLAN          # noqa: F401
except Exception:
    pass
for _mod in ("scapy.contrib.mpls", "scapy.contrib.gtp",
             "scapy.contrib.geneve"):
    try:
        __import__(_mod)
    except Exception:
        pass

# UDP tunnels the descent objects recognise, and the dport they key on.
UDP_TUNNEL_PORT = {"vxlan": 4789, "geneve": 6081, "gtpu": 2152,
                   "gue": 6080, "fou": 5555}


def ip_proto(ip):
    return ip.proto if isinstance(ip, IP) else ip.nh


def ip_layers(pkt):
    """All IP/IPv6 layers, outermost first."""
    out, cur = [], pkt
    while cur is not None and not isinstance(cur, NoPayload):
        if isinstance(cur, (IP, IPv6)):
            out.append(cur)
        cur = cur.payload
    return out


def emit_from(ip):
    """(src, dst, proto, sport, dport) from an IP layer's direct L4, or None."""
    p = ip.payload
    if isinstance(p, TCP):
        return (ip.src, ip.dst, 6, int(p.sport), int(p.dport))
    if isinstance(p, UDP):
        return (ip.src, ip.dst, 17, int(p.sport), int(p.dport))
    if isinstance(p, ICMP) and isinstance(ip, IP):
        return (ip.src, ip.dst, 1, 0, 0)
    return None


def expected_flow(pkt, mode):
    ips = ip_layers(pkt)
    if not ips:
        return None
    target = ips[0]
    if len(ips) >= 2:
        if mode == "gre" and ip_proto(ips[0]) == 47:
            target = ips[1]
        elif mode == "ipip" and ip_proto(ips[0]) in (4, 41):
            target = ips[1]
        elif mode in UDP_TUNNEL_PORT:
            p = ips[0].payload
            if isinstance(p, UDP) and int(p.dport) == UDP_TUNNEL_PORT[mode]:
                target = ips[1]
    return emit_from(target)


def main():
    args = sys.argv[1:]
    mode = "none"
    if len(args) >= 2 and args[0] == "--mode":
        mode, args = args[1], args[2:]
    if len(args) != 1:
        sys.stderr.write("usage: oracle.py [--mode <none|gre|ipip|vxlan|"
                         "geneve|gtpu|gue|fou>] <pcap>\n")
        return 2
    for idx, pkt in enumerate(rdpcap(args[0]), 1):
        flow = expected_flow(pkt, mode)
        if flow is None:
            continue
        print("%d,%s,%s,%u,%u,%u" % (idx, flow[0], flow[1], flow[2],
                                     flow[3], flow[4]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
