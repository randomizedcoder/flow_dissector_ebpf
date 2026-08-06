#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# oracle.py — compute the expected inner flow 5-tuple for every packet in a
# pcap, using scapy as an independent parser, and print it in the exact CSV
# format `parity_test -D` emits:
#
#     <pkt-index>,<src>,<dst>,<ip_proto>,<sport>,<dport>
#
# This is the ground truth the run-pcaps example diffs the eBPF objects'
# output against — the "scapy as oracle" method: a second, independent
# implementation of the descent, so agreement is real evidence of
# correctness (not a tautology).
#
# The rule mirrors what the fast_flow_<encap> objects extract: descend to
# the INNERMOST IP header (past VLAN/QinQ/PPPoE/MPLS/GRE/IP-in-IP/VXLAN/
# Geneve/GTP-U — whatever scapy parses) and read its L4 ports. A line is
# emitted for every packet with an innermost IPv4/IPv6 carrying TCP, UDP or
# (IPv4) ICMP — i.e. everything an object could fast-path. Packets with no
# such inner flow (ARP, pure L2, SCTP/ESP payloads, …) emit nothing; the
# objects return BPF_FLOW_DISSECTOR_CONTINUE for those, so there is nothing
# to compare.
#
# The example joins on the packet index and only checks packets an object
# actually fast-pathed, so emitting a superset here is harmless.
#
# Usage:  python3 oracle.py <pcap>   (requires scapy)

import sys

from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP
from scapy.packet import NoPayload

# Pull in the tunnel layers scapy doesn't bind by default so it descends
# them too (VXLAN is in scapy.layers; MPLS/GTP/Geneve live in contrib).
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


def innermost_flow(pkt):
    """Return (src, dst, ip_proto, sport, dport) of the innermost IP flow,
    or None if the packet has no innermost IPv4/IPv6 + TCP/UDP/ICMP."""
    last_ip = None      # deepest IP/IPv6 layer seen so far
    l4 = None           # first TCP/UDP/ICMP after that IP

    layer = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, (IP, IPv6)):
            last_ip = layer
            l4 = None                   # reset: we want THIS ip's L4
        elif isinstance(layer, (TCP, UDP, ICMP)) and last_ip is not None \
                and l4 is None:
            l4 = layer
        layer = layer.payload

    if last_ip is None or l4 is None:
        return None

    # ip_proto as the objects report it: derived from the L4 layer, not the
    # IP next-header (which for IPv6-with-ext-headers would be the ext type).
    if isinstance(l4, TCP):
        return (last_ip.src, last_ip.dst, 6, int(l4.sport), int(l4.dport))
    if isinstance(l4, UDP):
        return (last_ip.src, last_ip.dst, 17, int(l4.sport), int(l4.dport))
    if isinstance(l4, ICMP) and isinstance(last_ip, IP):
        return (last_ip.src, last_ip.dst, 1, 0, 0)   # IPv4/ICMP, zero ports
    return None


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: oracle.py <pcap>\n")
        return 2
    pkts = rdpcap(sys.argv[1])
    for idx, pkt in enumerate(pkts, 1):
        flow = innermost_flow(pkt)
        if flow is None:
            continue
        src, dst, proto, sport, dport = flow
        print("%d,%s,%s,%u,%u,%u" % (idx, src, dst, proto, sport, dport))
    return 0


if __name__ == "__main__":
    sys.exit(main())
