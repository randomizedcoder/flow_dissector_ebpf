# flow_dissector_ebpf

A collection of loadable eBPF **flow dissectors**, one per encapsulation, tuned
for performance. Each object is a linear, fixed-offset dissector for a specific
packet shape that you attach to the Linux `flow_dissector` hook — so the kernel's
flow hashing (RSS/RPS/RFS, `fq`/`fq_codel`/`cake`, bonding) runs on a
purpose-built fast path instead of the general software dissector.

**Two reasons to use one:**

1. **Speed.** Each object costs roughly **½ the CPU cycles** of the in-tree BPF
   flow dissector (~**2× faster** per packet) across x86 and ARM — see
   [`docs/performance.md`](docs/performance.md).
2. **Deeper descent for correct hashing.** Some objects descend *into* tunnels so
   the hash is computed on the **inner** flow. This is not just faster — it
   fixes flow-hashing behaviour. For example, **VXLAN** without inner descent
   hashes every inner flow between two VTEPs onto the same outer 5-tuple, pinning
   them all to one RX queue and causing **packet reordering under load** (a real
   production failure). `fast_flow_vxlan` descends to the inner flow and spreads
   it across queues — [`examples/vxlan-descent`](examples/vxlan-descent) shows
   1 vs 1000 hash buckets.

You load **only the encapsulation you run**, so there is no in-kernel
maintenance surface and no "which shapes deserve a fast path" question.

## Fast path, with fallback

Attaching one of these never drops or mis-hashes traffic it wasn't built for.
The kernel calls the attached object for each packet, and the object returns:

- **`BPF_OK`** — it recognised the shape and filled in the flow keys (the fast
  path won); the kernel uses them.
- **`BPF_FLOW_DISSECTOR_CONTINUE`** — the packet isn't the shape this object
  handles; the kernel **falls back to its own built-in software flow dissector**
  for that packet. This is the important case: try the fast eBPF path, and if it
  doesn't apply, the normal kernel dissector takes over.
- **`BPF_DROP`** — the packet *is* the shape but is truncated/malformed; treated
  as undissectable.

So it's the same "try the fast path, fall back to the slow path" model as an
in-kernel specialised dissector — except the fallback is triggered per packet by
the `CONTINUE` return code, and the objects/loader also support an optional
intermediate slow-path BPF program (`--slow-path`) that a miss tail-calls into
before falling back.

## The menu

| Object | Fast-paths (all include eth + IPv4/IPv6 + TCP/UDP) |
|---|---|
| `fast_flow_eth_ip` | plain Ethernet / IP |
| `fast_flow_vlan`   | + 802.1Q VLAN |
| `fast_flow_qinq`   | + 802.1AD / QinQ |
| `fast_flow_mpls`   | + single MPLS label → inner IP |
| `fast_flow_ipip`   | + IPIP / 4in6 / 6in4 |
| `fast_flow_gre`    | + GRE (v0) inner |
| `fast_flow_pppoe`  | + PPPoE session |
| `fast_flow_vxlan`  | + VXLAN **inner-flow descent** |
| `fast_flow_geneve` | + Geneve **inner-flow descent** |
| `fast_flow_gtpu`   | + GTP-U **inner-flow descent** |
| `fast_flow_gue`    | + GUE **inner-flow descent** (configured port) |
| `fast_flow_fou`    | + FOU **inner-flow descent** (configured port) |

## Quick start

With [Nix](https://nixos.org/download), applying a dissector is a **single
command** on a fresh clone — no build step, no file paths (Nix builds the object
and loader hermetically, then attaches it and holds it until Ctrl-C):

```sh
git clone https://github.com/randomizedcoder/flow_dissector_ebpf
cd flow_dissector_ebpf

sudo nix run .#apply-vxlan     # attach the VXLAN inner-flow dissector
sudo nix run .#apply-eth-ip    # or just the basic eth+IP+TCP/UDP fast path
sudo nix run .#apply -- gtpu   # generic form: pick any shape at runtime
```

Add loader flags after `--`, e.g. `sudo nix run .#apply-vxlan -- --netns /var/run/netns/blue`.

New to Nix? [`docs/nix-intro.md`](docs/nix-intro.md) gets you from zero to that
command (install, enable flakes, and what `nix run`/`build`/`develop` do).

Without Nix, build and attach manually:

```sh
make -C bpf                        # build the 12 objects (needs clang + libbpf)
cargo build --release --manifest-path loader/Cargo.toml
sudo ./loader/target/release/flow-dissector-loader \
    --bpf bpf/fast_flow_vxlan.bpf.o --hold
```

Full worked example: [`docs/quickstart.md`](docs/quickstart.md). To keep a
dissector attached across reboots, run it as a systemd service (a generated
unit, the shipped unit files, or the NixOS module) —
[`docs/systemd.md`](docs/systemd.md).

## Documentation

- [`docs/nix-intro.md`](docs/nix-intro.md) — new to Nix? install it, enable
  flakes, and understand the one-command apply.
- [`docs/quickstart.md`](docs/quickstart.md) — clone → build → load → verify.
- [`docs/non-deterministic-os.md`](docs/non-deterministic-os.md) — build and run
  on Fedora / Ubuntu without Nix (exact packages + the version traps).
- [`docs/systemd.md`](docs/systemd.md) — load a dissector persistently
  (boot-time) via systemd, on any distro or declaratively on NixOS.
- [`docs/design.md`](docs/design.md) — why these are faster, and how the objects
  are structured (shared inner extractor + thin per-encapsulation shim).
- [`docs/performance.md`](docs/performance.md) — the measurements: per-shape
  ns/pkt across x86/ARM, live-path cyc/pkt soak, and the correctness gate.

## Repository layout

```
bpf/       the 12 fast_flow_<encap>.bpf.c sources + shared inner header + Makefile
loader/    Rust userspace loader (attaches an object to the flow_dissector hook)
bench/     benchmark_bpf + parity_test harness (ns/pkt + the Gold correctness gate)
corpus/    scapy generators (gen/) + committed gold CSVs + samples/broad-coverage.pcap
examples/  vxlan-descent — reordering demo; run-pcaps — feed real traffic through the objects
systemd/   unit files + installer for persistent (boot-time) loading
perf/      raw measurement results
docs/      the documents above
flake.nix  hermetic + cross-ISA builds (objects, bench, loader, dev shell, NixOS module)
```

## Try it on real traffic

[`examples/run-pcaps`](examples/run-pcaps) feeds a 520-shape generated capture
through the objects and reports, per (pcap, object), how much each fast-pathed,
whether those extractions are correct (checked against an independent scapy
oracle), and how much fell back to the kernel dissector:

```sh
sudo nix run .#run-pcaps                       # the curated matrix
sudo nix run .#run-pcaps -- /path/to.pcap vxlan  # any pcap through any object
```

## Origin

These objects come out of a Linux kernel flow_dissector fast-path proposal
([netdev thread](https://lore.kernel.org/netdev/20260716004357.3652679-1-dave.seddon.ca@gmail.com/)).
The maintainers preferred the BPF flow dissector to new in-kernel C for these
shapes — so this repo provides exactly that: fast, loadable, per-shape BPF
dissectors, out of tree. See [`docs/design.md`](docs/design.md) for the full
rationale.

## License

MIT — see [LICENSE](LICENSE). The `bench/` harness files retain their original
BSD-2-Clause headers (they derive from BSD-licensed sample code).
