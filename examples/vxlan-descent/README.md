# Example: VXLAN inner-flow descent — the reordering fix, demonstrated

The production motivation for `fast_flow_vxlan`. Without inner-flow descent,
every inner flow between two VTEPs hashes to the **outer** VXLAN 5-tuple, so
RSS/RPS/RFS pin them all to one RX queue/CPU — and under load that single-queue
collapse causes packet **reordering** (observed in production).

## What determines the fix

`skb->hash` — which RSS (NIC), RPS and RFS all steer by — is
`flow_hash_from_keys(<the flow dissector's keys>)`. So the number of **distinct
flow keys** the dissector produces across a set of inner flows is exactly the
number of distinct hash buckets, i.e. how many queues/CPUs the traffic can
spread across. Descent changes the keys from the outer tuple to the inner tuple;
that is the whole mechanism.

## Run it

```sh
# 1. Build the object and the parity tool
make -C ../../bpf fast_flow_vxlan.bpf.o
make -C ../../bench parity_test

# 2. Generate the demo pcap: 1000 VXLAN packets, FIXED outer 5-tuple
#    (192.0.2.1:12345 -> 192.0.2.2:4789), 1000 DISTINCT inner flows
python3 gen_vxlan_demo.py            # writes ./vxlan-demo.pcap

# 3. Dump the extracted flow key per packet and count distinct keys
#    (= distinct RX hash buckets = queue/CPU spread). Needs root/CAP_BPF.
sudo ../../bench/parity_test -D -f ../../bpf/fast_flow_vxlan.bpf.o \
     vxlan-demo.pcap | cut -d, -f2- | sort -u | wc -l
```

`parity_test -D` prints `pkt,src,dst,ip_proto,sport,dport` per fast-path hit;
dropping the packet index (`cut -d, -f2-`) and counting unique lines gives the
distinct-key (hash-bucket) count.

## Result

    distinct flow keys (= distinct RX hash buckets = queue/CPU spread):
      in-tree BPF dissector (no descent, outer 5-tuple):     1
      fast_flow_vxlan       (inner-flow descent):         1000

    sample keys, in-tree (all identical):
      192.0.2.1,192.0.2.2,17,12345,4789
      192.0.2.1,192.0.2.2,17,12345,4789
    sample keys, fast_flow_vxlan (all distinct):
      10.0.0.1,10.0.0.2,6,1024,80
      10.0.1.1,10.0.1.2,6,1025,80

(The in-tree column needs the Linux selftest `bpf_flow.kern.o`, which this repo
does not ship — it stops at the outer UDP, so every packet yields the same key.
`fast_flow_vxlan` descends to the inner flow.)

## Interpretation

- **Without descent:** 1 hash bucket → all 1000 inner flows land on a single RX
  queue/CPU → head-of-line contention and **reordering** under load. This is the
  in-tree behaviour today (the kernel C dissector and the in-tree BPF dissector
  both stop at the outer UDP).
- **With `fast_flow_vxlan`:** 1000 hash buckets → inner flows spread across every
  RX queue/CPU → per-inner-flow fairness, no single-queue collapse, **no
  reordering**.

The same argument holds for `fast_flow_geneve` / `gtpu` / `gue` / `fou`
(inner-flow descent), and is why descent is a hashing-*policy* change the
operator opts into by loading the object — the "load it when you want it" model.
