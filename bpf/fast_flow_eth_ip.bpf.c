// SPDX-License-Identifier: GPL-2.0
//
// fast_flow_eth_ip: the base flow-dissector object — plain eth +
// IPv4/IPv6 + {TCP,UDP,ICMP}, no encapsulation. This is the common inner
// every other object also carries; loaded on its own it fast-paths
// untagged IP traffic and returns BPF_FLOW_DISSECTOR_CONTINUE for
// everything else (the kernel software flow dissector then handles it).
//
// The inner extractors + jmp_table live in fast_flow_inner.h, shared
// verbatim by every fast_flow_<encap>.bpf.c so the 5-tuple logic has a
// single source of truth.
//
// Spec: IPv4 RFC 791, IPv6 RFC 8200, TCP RFC 9293, UDP RFC 768.
// Portability: requires the BPF_FLOW_DISSECTOR_CONTINUE return code (BPF
// uapi) and bpf_tail_call_static (libbpf >= 0.7). See fast_flow_inner.h
// for the CO-RE rationale.
//

#include "fast_flow_inner.h"

/* ─── Entry: plain-IP signature match + tail-call dispatch ──────────────
 *
 * The kernel (or BPF_PROG_TEST_RUN) pre-sets keys->n_proto from the
 * Ethernet header and keys->nhoff = ETH_HLEN before calling us, so we
 * begin at L3. Fast-path gate for IPv4: IHL=5 (no options) AND no
 * fragmentation. IPv6: no extension headers (nexthdr is a fast-path L4).
 * Anything else -> slow path.
 */
SEC("flow_dissector")
int _dissect(struct __sk_buff *skb)
{
	struct bpf_flow_keys *keys = skb->flow_keys;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 nhoff = keys->nhoff;

	/* Bound nhoff so the verifier can prove data + nhoff + sizeof(hdr)
	 * stays in-bounds inside the dispatcher. */
	if (nhoff > 128)
		return BPF_FLOW_DISSECTOR_CONTINUE;

	/* No encapsulation to unwrap: keys->nhoff already at L3, n_proto is
	 * the L3 ethertype. Straight to the shared inner dispatch. */
	return fast_dispatch_l3(skb, data, data_end, nhoff, keys->n_proto);
}

char _license[] SEC("license") = "GPL";
