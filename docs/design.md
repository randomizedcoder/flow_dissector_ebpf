# Design — why these dissectors are faster

## The problem

The kernel computes `skb->hash` by running a **flow dissector** over each packet
to extract a flow key (addresses, ports, and — for tunnels — whatever it descends
to), then hashing that key. That hash drives RSS/RPS/RFS queue selection, the
`fq`/`fq_codel`/`cake` qdiscs, and bonding. So the dissector runs in the RX hot
path, per packet.

The kernel has two dissectors:

- the **software C dissector** (`__skb_flow_dissect`): a general, table-driven
  parser that walks arbitrary protocol stacks;
- the **in-tree BPF flow dissector** (`bpf_flow.c`, `BPF_PROG_TYPE_FLOW_DISSECTOR`):
  a BPF program you can attach per network namespace to override the C path.

Both are general-purpose. Generality costs cycles: branchy protocol dispatch,
per-header re-lookups, and a tail-call structure that a JIT can't flatten.

## The idea

On a given machine you usually know the encapsulation you care about. If you
commit to *one* shape, the dissector collapses to a short, straight-line sequence
of **fixed-offset loads and bounds checks** — no general dispatch. That is what
each `fast_flow_<encap>.bpf.o` is: a linear dissector for exactly one shape, plus
the universal `eth + IPv4/IPv6 + TCP/UDP` inner path.

The result costs roughly **half the CPU cycles** of the in-tree BPF dissector
(~2× faster per packet) — see [`performance.md`](performance.md). And because the
choice of shape is made by *which object you load*, the kernel never has to pick
which shapes deserve a fast path.

### Safety: misses fall back, never drop

Each object returns `BPF_FLOW_DISSECTOR_CONTINUE` for anything it doesn't
recognise, so the kernel falls back to its own software dissector. Attaching one
of these is therefore strictly a fast path for the shape it targets and a no-op
for everything else — it cannot drop or misparse packets it wasn't built for.

## Structure — shared inner, thin per-encapsulation shim

Duplication across a dozen objects would be a maintenance problem, so the inner
flow logic lives in exactly one place:

- **`bpf/fast_flow_inner.h`** — the four inner extractors (IPv4/IPv6 × TCP/UDP,
  plus ICMP), a `jmp_table` PROG_ARRAY of tail-call targets, and the `CHAIN_*`
  indices. This is the single source of truth for the inner 5-tuple.
- **`bpf/fast_flow_<encap>.bpf.c`** — includes the header and defines the
  `_dissect` entry: it recognises plain IP **and** the one encapsulation,
  advances `keys->nhoff` past the L2/encap stride, rewrites `keys->n_proto` (the
  kernel unwrap pattern), then `bpf_tail_call`s into the shared inner. Each shim
  is only ~50–90 lines.

A single netns attaches exactly one flow_dissector program, so each object must
be self-contained (inner + its encap) rather than a shared library — hence one
object per shape, each thin.

## Descent — a hashing-policy change, not just speed

Five objects — `vxlan`, `geneve`, `gtpu`, `gue`, `fou` — descend *into* the
tunnel and hash on the **inner** flow. This is qualitatively different from the
fast-path objects: it changes *what* the hash is computed from.

Why it matters: between two tunnel endpoints the **outer** 5-tuple is fixed (one
VTEP/eNB pair, often a fixed outer source port). If the dissector stops at the
outer header — as the in-tree dissectors do for these tunnels — every inner flow
hashes to the same value, so RSS/RPS/RFS pin them all to a single RX queue/CPU.
Under load that single-queue collapse causes **packet reordering** (a real
production failure on VXLAN; GTP-U is worse — millions of subscriber flows per
tunnel with no outer entropy at all).

Descending to the inner flow restores per-flow hash entropy, spreading inner
flows across queues. [`examples/vxlan-descent`](../examples/vxlan-descent) shows
this directly: 1 hash bucket without descent vs 1000 with it, for 1000 inner
flows under a fixed outer tuple.

Because descent deliberately *changes the hash*, it is opt-in by construction —
you load `fast_flow_vxlan` (etc.) on the netns where that UDP port is a tunnel by
policy. FOU/GUE have no well-known port, so those objects take the port as a
load-time `#define` (`GUE_UDP_PORT` / `FOU_UDP_PORT`); GUE is self-describing via
`guehdr.proto_ctype`, while bare FOU infers the inner IP version from the first
nibble (as GTP-U does).

## Correctness — the Gold gate

Each object is validated against a **ground-truth-by-construction** corpus:
`corpus/gen/GEN.py` builds synthetic per-shape packets with *known* inner flows
and emits both the pcap and a golden CSV of the correct inner 5-tuple. The
harness (`bench/parity_test -D`) extracts each object's inner 5-tuple and diffs
it against the golden CSV; **GOLD** means every packet matched.

This is the key to verifying the descents: no in-tree BPF dissector descends into
these tunnels, so there is no kernel oracle to compare against — but the golden
CSV *is* the correct answer, because the packet was built from it. For the five
shapes that do have an in-tree equivalent (eth_ip, vlan, qinq, ipip, gre), the
objects are additionally byte-identical to the stock in-tree BPF dissector over
the same corpus.

## Scope notes baked into the objects

Each source documents its bounds; the notable ones:

- `ipip` — IPv4-outer tunnels only (IPIP 4in4, 6in4).
- `gre` — version 0 only (incl. optional checksum/key/sequence and TEB).
- `mpls` — single label (bottom-of-stack). This goes *beyond* the in-tree BPF
  dissector, whose MPLS handling is a stub that validates a label but extracts no
  inner 5-tuple; `fast_flow_mpls` descends to the inner IP.
- `pppoe` — the in-tree BPF dissector drops PPPoE entirely, so `fast_flow_pppoe`
  is pure new coverage.

## Origin

This work began as a proposal to add these fast paths to the kernel in C
([netdev thread](https://lore.kernel.org/netdev/20260716004357.3652679-1-dave.seddon.ca@gmail.com/)).
The maintainers' feedback was that the BPF flow dissector already offers a linear
fast path and is the right place for shape-specific dissectors — and that which
shapes deserve a fast path is subjective. This repo takes that seriously: every
shape is a separate **loadable** BPF object, the operator loads only what they
run, and nothing lands as in-kernel maintenance surface.
