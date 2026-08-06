# Quick start

A worked example: clone the repo, build the VXLAN inner-flow dissector, attach
it, and verify it descends to the inner flow.

## 0. The one-command path (Nix)

If you have [Nix](https://nixos.org/download), you don't need any of the manual
steps below to *apply* a dissector — a single command on a fresh clone builds the
object and loader hermetically and attaches it (holding until Ctrl-C, then
detaching cleanly):

```sh
sudo nix run .#apply-vxlan                 # VXLAN inner-flow descent
sudo nix run .#apply-eth-ip                # basic eth+IP+TCP/UDP fast path
sudo nix run .#apply -- gtpu               # generic: any shape by name
sudo nix run .#apply-vxlan -- --netns /var/run/netns/blue   # into a netns
```

The rest of this guide is the manual/from-source path and the verification steps.

## 1. Prerequisites

You need `clang`/LLVM with the BPF target, `libbpf`, `libelf`, `zlib` and
`libpcap` development headers, and (for the loader) a Rust toolchain. Loading and
running a `flow_dissector` BPF program needs `CAP_NET_ADMIN`/`CAP_BPF` (i.e.
root) and a kernel new enough to support the `flow_dissector` BPF hook and the
`BPF_FLOW_DISSECTOR_CONTINUE` fallback return code.

Two ways to get the toolchain:

```sh
# A) Nix (hermetic; also gives cross-ISA builds)
nix develop            # drops you in a shell with everything

# B) Your distro (Fedora / Ubuntu) — full recipe + version traps:
#    see docs/non-deterministic-os.md
```

The distro path is documented in full, with the exact `dnf`/`apt` package
lists and the `rustc`/`libbpf` version traps, in
[`non-deterministic-os.md`](non-deterministic-os.md).

## 2. Build

With plain make:

```sh
make -C bpf                                              # the 12 .bpf.o objects
make -C bench                                            # benchmark_bpf + parity_test
cargo build --release --manifest-path loader/Cargo.toml # the loader
```

Or hermetically with Nix:

```sh
nix build .#objects        # -> result/  (the 12 .bpf.o)
nix build .#bench          # -> result/bin/{benchmark_bpf,parity_test,bench_menu.sh}
nix build .#loader         # -> result/bin/flow-dissector-loader
```

## 3. Attach the VXLAN dissector

```sh
sudo ./loader/target/release/flow-dissector-loader \
    --bpf bpf/fast_flow_vxlan.bpf.o --hold
```

`--hold` keeps it attached until you press Ctrl-C, then detaches cleanly. Confirm
it is attached from another shell:

```sh
sudo bpftool net show          # look for a flow_dissector program
```

To attach inside a specific network namespace, add `--netns /var/run/netns/<name>`.
The loader `setns()`es into that namespace first — this is required because the
legacy flow_dissector attach targets the caller's *current* netns and rejects a
non-zero target fd. (See [`loader/README.md`](../loader/README.md).)

Once attached, everything that hashes flows in that netns — RSS/RPS/RFS,
`fq`/`fq_codel`/`cake`, bonding — computes the hash from the dissector's keys.
For `fast_flow_vxlan` that is the **inner** flow.

### Keep it attached across reboots (systemd)

The `--hold` process above lasts only as long as the terminal. To make a
dissector persistent, run it as a `Type=simple` systemd service. With Nix you
can generate a ready-to-install unit with the loader and object baked in as
store paths:

```sh
nix run .#gen-systemd-unit -- vxlan \
    | sudo tee /etc/systemd/system/flow-dissector-vxlan.service
sudo systemctl daemon-reload
sudo systemctl enable --now flow-dissector-vxlan

# Pin the store paths so GC can't delete a running service's binary:
nix profile install .#loader .#objects
```

Without Nix, the repo ships unit files (`systemd/flow-dissector@.service`) and
an installer. Either way, the full guide — the template unit, the NixOS module,
capabilities vs root — is in [`systemd.md`](systemd.md).

## 4. Verify the descent (the reordering fix)

```sh
cd examples/vxlan-descent
python3 gen_vxlan_demo.py                       # 1000 VXLAN pkts, fixed outer,
                                                # 1000 distinct inner flows
sudo ../../bench/parity_test -D \
     -f ../../bpf/fast_flow_vxlan.bpf.o vxlan-demo.pcap \
     | cut -d, -f2- | sort -u | wc -l           # -> 1000 distinct inner keys
```

`fast_flow_vxlan` yields **1000** distinct flow keys (one per inner flow); the
in-tree dissector, which stops at the outer UDP, would yield **1** — every inner
flow collapsing onto one hash bucket. That collapse is what causes single-queue
pinning and reordering under load. Full write-up:
[`examples/vxlan-descent/README.md`](../examples/vxlan-descent/README.md).

## 5. Correctness gate + microbench (optional)

`bench_menu.sh` runs each object over its synthetic corpus, dumps the extracted
inner 5-tuple, and diffs it against the committed ground-truth CSV (the **Gold**
gate), plus reports ns/pkt from `BPF_PROG_TEST_RUN`:

```sh
python3 corpus/gen/GEN.py                       # generate the per-shape corpus
sudo OBJDIR=bpf CORPUS=corpus \
     BENCHMARK_BPF=bench/benchmark_bpf PARITY_TEST=bench/parity_test \
     bench/bench_menu.sh

# or, fully wrapped by Nix (builds corpus + objects + bench):
sudo nix run .#gold-gate
```

Every shape should report `GOLD`. See [`performance.md`](performance.md) for
reference numbers.

## Which object do I load?

Load the one matching the encapsulation your traffic actually uses (see the menu
table in the [README](../README.md)). Each object self-contains the common
`eth + IPv4/IPv6 + TCP/UDP` inner path, so plain traffic is handled too; anything
it doesn't recognise returns `BPF_FLOW_DISSECTOR_CONTINUE` and falls back to the
kernel's software dissector — no dropped packets.
