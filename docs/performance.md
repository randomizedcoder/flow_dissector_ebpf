# Performance

Two instruments, plus a correctness gate. Raw data is in [`../perf/`](../perf/).

1. **Microbench** — `BPF_PROG_TEST_RUN` reports the kernel-measured average time
   for one JITed invocation of the program on a packet. This isolates the
   dissector's own cost. Each object is run over its per-shape corpus, versus the
   in-tree `bpf_flow.kern.o`. Harness: `bench/bench_menu.sh` (or `nix run
   .#gold-gate`).
2. **Soak** — the object is attached on a DUT under live 64 B pktgen traffic with
   RPS on, forcing `skb_get_hash → dissector` per packet; `perf stat` cycles
   divided by received packets gives whole-box cyc/pkt. This is the authoritative
   in-RX-path cost.

## Microbench — ns/pkt (fast / in-tree; lower is better)

All 12 objects, across two x86 microarchitectures and ARM Cortex-A76:

| shape  | l2 (x86 Zen 2) | hp5 (x86 Zen 1) | pi5 (ARM A76) |
|--------|:--------------:|:---------------:|:-------------:|
| eth_ip | 20 / 64 | 26 / 80 | 45 / 129 |
| vlan   | 17 / 63 | 21 / 88 | 34 / 134 |
| qinq   | 16 / 57 | 20 / 78 | 23 / 110 |
| ipip   | 22 / 70 | 26 / 86 | 52 / 172 |
| gre    | 26 / 76 | 29 / 93 | 64 / 173 |
| mpls   | 17 / 57 | 23 / 72 | 38 / 144 |
| pppoe  | 16 / 54 | 20 / 68 | 36 / 146 |
| vxlan  | 24 / 63 | 29 / 82 | 58 / 165 |
| geneve | 23 / 64 | 27 / 97 | 58 / 136 |
| gtpu   | 24 / 64 | 31 / 81 | 50 / 179 |
| gue    | 25 / 63 | 29 / 81 | 57 / 164 |
| fou    | 24 / 62 | 30 / 81 | 40 / 164 |

Every object is roughly **2–4× faster** than the in-tree BPF dissector on every
microarchitecture — about **half the CPU cycles or less**. Note that for
`vxlan`/`geneve`/`gtpu`/`gue`/`fou` this is *while doing more work*: our object
descends to the inner flow, which the in-tree dissector never reaches (it stops
at the outer UDP). FOU/GUE have no in-tree equivalent at all.

Raw CSVs: [`perf/microbench-l2-x86-zen2.csv`](../perf/microbench-l2-x86-zen2.csv),
[`perf/microbench-hp5-x86-zen1.csv`](../perf/microbench-hp5-x86-zen1.csv),
[`perf/microbench-pi5-arm-a76.csv`](../perf/microbench-pi5-arm-a76.csv).

## Soak — cyc/pkt in the live RX path

hp2 → hp5 over an Intel X710 (Zen 1 DUT, net-next 7.2), 64 B pktgen, RPS on,
3 runs. Full log: [`perf/soak-hp2-hp5.md`](../perf/soak-hp2-hp5.md).

| flow dissector | mean cyc/pkt | vs kernel C path |
|---|---:|---|
| none (kernel C dissector) | 7356 | baseline |
| in-tree BPF `bpf_flow.kern.o` | 12029 | **+4673 (+64%)** |
| `fast_flow_eth_ip` (this repo) | 7514 | **+158 (+2%)** |

The general in-tree BPF dissector adds **+64%** cyc/pkt in the live softirq (per-
packet BPF invocation + tail-call dispatch) and pushed the DUT toward RX drops
under equal load. Our object is nearly free over the kernel's own C dissector —
so "just use the BPF dissector" is only *performant* with a fast, shape-specific
object like these.

## Correctness — Gold gate on all 12 shapes

Every object passes a **GOLD** gate: its extracted inner 5-tuple equals the
correct answer for every packet in its corpus. The correct answer is
ground-truth-by-construction — `corpus/gen/GEN.py` builds each packet *from* a
known inner flow and writes that flow to `corpus/gold/<shape>.csv`, so the golden
CSV is the oracle (this is what lets the tunnel descents, for which no in-tree
BPF oracle exists, be verified). `bench/parity_test -D` extracts and diffs.

For the five shapes with an in-tree equivalent (eth_ip, vlan, qinq, ipip, gre)
the objects are additionally byte-identical to the stock in-tree BPF dissector
over the same corpus.

The Gold gate is a property of the object's bytecode (the kernel JITs it at
load), so it holds identically on any architecture that loads the object. A
hermetic `nix flake check` (`gold-csv-stable`) additionally verifies that
regenerating the corpus reproduces the committed golden CSVs.

## Descent — hash distribution

For the tunnel-descent objects the payoff is measured as hash distribution, not
cyc/pkt. Under a fixed outer 5-tuple and 1000 distinct inner flows,
`fast_flow_vxlan` produces **1000** distinct flow keys (hash buckets) versus
**1** for the outer-only in-tree dissector — i.e. inner flows spread across every
RX queue instead of collapsing onto one. Full demo and method:
[`perf/vxlan-descent-demo.md`](../perf/vxlan-descent-demo.md) and
[`examples/vxlan-descent`](../examples/vxlan-descent).

## Cross-ISA notes

ARM (Cortex-A76) numbers above are from a Raspberry Pi 5. The BPF objects
themselves are architecture-neutral bytecode (JITed at load); the harness
binaries are cross-compiled on x86 via the flake (`nix build .#bench-aarch64`,
`.#bench-riscv64`) — no emulation.

**RISC-V:** the objects build and are byte-identical, but the RISC-V board tested
(a BananaPi-F3, kernel without `CONFIG_BPF_JIT`) rejects *every* flow_dissector
BPF program at verify time — including the kernel's own `bpf_flow.kern.o`. That
is a DUT-kernel limitation, not a property of these objects; it needs a kernel
rebuilt with `CONFIG_BPF_JIT=y`. Details:
[`perf/riscv-bpi-f3-note.md`](../perf/riscv-bpi-f3-note.md).
