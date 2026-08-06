// SPDX-License-Identifier: GPL-2.0
//
// fast_flow_qinq: 802.1AD + 802.1Q double-tagged (QinQ) traffic over
// IPv4/IPv6 + {TCP,UDP,ICMP}, and also single 802.1Q and plain IP. Load
// this on a netns carrying QinQ.
//
// Follows the kernel BPF flow dissector's double-tag rule: an outer
// 802.1AD tag must wrap an inner 802.1Q tag; triple-tagging is
// unsupported.
//
// Spec: IEEE 802.1ad (provider bridging / QinQ), IEEE 802.1Q.
//

#include "fast_flow_inner.h"

struct vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

SEC("flow_dissector")
int _dissect(struct __sk_buff *skb)
{
	struct bpf_flow_keys *keys = skb->flow_keys;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 nhoff = keys->nhoff;
	__be16 proto = keys->n_proto;

	if (nhoff > 128)
		return BPF_FLOW_DISSECTOR_CONTINUE;

	/* Outer 802.1AD service tag: the kernel accepts only 802.1AD+802.1Q,
	 * so require an inner 802.1Q customer tag. */
	if (proto == bpf_htons(ETH_P_8021AD)) {
		struct vlan_hdr *vlan = data + nhoff;

		if ((void *)(vlan + 1) > data_end)
			return BPF_FLOW_DISSECTOR_CONTINUE;
		if (vlan->h_vlan_encapsulated_proto != bpf_htons(ETH_P_8021Q))
			return BPF_FLOW_DISSECTOR_CONTINUE;
		nhoff += sizeof(*vlan);
		proto = bpf_htons(ETH_P_8021Q);
	}

	/* Inner (or single) 802.1Q tag → unwrap to the L3 ethertype. */
	if (proto == bpf_htons(ETH_P_8021Q)) {
		struct vlan_hdr *vlan = data + nhoff;

		if ((void *)(vlan + 1) > data_end)
			return BPF_FLOW_DISSECTOR_CONTINUE;
		proto = vlan->h_vlan_encapsulated_proto;
		nhoff += sizeof(*vlan);
		/* No triple-tagging (matches the kernel). */
		if (proto == bpf_htons(ETH_P_8021Q) ||
		    proto == bpf_htons(ETH_P_8021AD))
			return BPF_FLOW_DISSECTOR_CONTINUE;
	}

	keys->nhoff = nhoff;
	keys->n_proto = proto;
	return fast_dispatch_l3(skb, data, data_end, nhoff, proto);
}

char _license[] SEC("license") = "GPL";
