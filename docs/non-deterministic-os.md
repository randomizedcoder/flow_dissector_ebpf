# Building on Fedora and Ubuntu (without Nix)

You can build and run everything here with plain distro packages — no Nix
required. This page is the full from-source recipe for **Fedora** and
**Ubuntu/Debian**.

One trade-off to be honest about up front: a distro build is
**non-deterministic**. You get whatever `clang`, `libbpf`, `rustc` and kernel
headers *your release happens to ship*, and those versions drift between
releases and over time. That is fine — it's a fully supported path — but it is
not the bit-for-bit reproducibility Nix gives (where every dependency is
pinned and content-hashed, so the build is identical on every machine or fails
loudly). If you want that, Nix installs cleanly on both Fedora and Ubuntu; see
[`nix-intro.md`](nix-intro.md). Otherwise, read on.

> **Build needs no privileges; running does.** Compiling the objects, loader
> and harness needs no root. *Loading* a dissector attaches a BPF program to
> the `flow_dissector` hook, which needs root / `CAP_NET_ADMIN`+`CAP_BPF` and a
> kernel new enough to support the hook and the `BPF_FLOW_DISSECTOR_CONTINUE`
> return code.

## 1. Install the toolchain

**Fedora:**

```sh
sudo dnf install -y \
  clang llvm make git gcc pkgconf-pkg-config \
  libbpf-devel kernel-headers \
  elfutils-libelf-devel zlib-devel libpcap-devel \
  cargo rust \
  python3 python3-scapy \
  bpftool
```

**Ubuntu / Debian:**

```sh
sudo apt update && sudo apt install -y \
  clang llvm make git gcc pkg-config \
  libbpf-dev linux-libc-dev \
  libelf-dev zlib1g-dev libpcap-dev \
  cargo rustc \
  python3 python3-scapy \
  linux-tools-common bpftool
```

What each group is for: `clang`/`llvm` compile the eBPF objects
(`clang -target bpf`); `libbpf` + kernel UAPI headers (`kernel-headers` /
`linux-libc-dev`) provide the `<bpf/*>` and `<linux/*>` headers they include;
`libelf` + `zlib` are libbpf's link-time deps, used by the loader and the
bench harness; `libpcap` is for the bench/parity tools; `cargo`/`rustc` build
the loader; `python3` + `scapy` regenerate the test corpus. `bpftool` is only
for runtime inspection.

## 2. Version traps

Three things bite on older releases — check these first if a build fails:

- **`rustc` ≥ 1.82.** The loader uses the stabilised `unsafe extern "C" { … }`
  block syntax (Rust 1.82, Oct 2024). Fedora's `rust` is current and fine.
  Ubuntu's distro `rustc` is frequently **too old** (22.04 ships ~1.66; check
  with `rustc --version`). If it's below 1.82, install a current toolchain with
  [rustup](https://rustup.rs) instead and build with that:
  ```sh
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  rustup default stable
  ```
- **`libbpf` ≥ 0.7 (a 1.x package is safest).** The loader and bench link the
  system libbpf. Ubuntu 22.04 ships 0.5 (too old); use **24.04+** (libbpf 1.3)
  or install a newer libbpf. Fedora's `libbpf-devel` is modern.
- **`bpftool` and kernel BTF are *not* build dependencies.** These objects use
  no CO-RE and generate no `vmlinux.h` skeleton, so you do **not** need
  `/sys/kernel/btf/vmlinux` or bpftool to compile. bpftool is handy only at
  runtime (`bpftool net show`). On Ubuntu it historically lived in
  `linux-tools-common` + `linux-tools-$(uname -r)`; newer releases have a
  standalone `bpftool` package (both are in the apt line above).

## 3. Build

```sh
git clone https://github.com/randomizedcoder/flow_dissector_ebpf
cd flow_dissector_ebpf

make -C bpf                                               # the 12 .bpf.o objects
cargo build --release --manifest-path loader/Cargo.toml  # the loader
make -C bench                                             # benchmark_bpf + parity_test
```

(If you installed Rust via rustup, make sure `~/.cargo/bin` is on your `PATH`
so that `cargo` is the rustup one.)

## 4. Run

Attach a dissector (needs root):

```sh
sudo ./loader/target/release/flow-dissector-loader \
    --bpf bpf/fast_flow_vxlan.bpf.o --hold
```

`--hold` keeps it attached until Ctrl-C, then detaches. Confirm from another
shell with `sudo bpftool net show` (look for a `flow_dissector` program). The
rest of the interactive walkthrough — attaching into a netns, verifying the
descent, the correctness gate — is in [`quickstart.md`](quickstart.md).

## 5. Make it persistent

To keep a dissector attached across reboots, install it as a systemd service
(same units on Fedora and Ubuntu):

```sh
sudo systemd/install.sh                              # after building (steps above)
sudo systemctl enable --now flow-dissector@vxlan
```

Full details — the template unit, capabilities vs root, status/stop — are in
[`systemd.md`](systemd.md).

## Why "non-deterministic"? (and when to prefer Nix)

Everything above pulls versions from your distro's repos, which change over
time and differ between Fedora, Ubuntu 22.04, Ubuntu 24.04, etc. Two machines
following this page can end up with different `clang`/`libbpf`/`rustc` and thus
subtly different binaries — usually fine, occasionally the source of a
"works here, not there" surprise (the `rustc`/`libbpf` traps above are exactly
that).

Nix removes that variable: it pins every dependency by content hash, so
`nix build`/`nix run` produce the same result on any Linux host or fail
identically. It installs alongside your normal package manager on both Fedora
and Ubuntu (nothing goes into `/usr`). If reproducibility matters to you, start
with [`nix-intro.md`](nix-intro.md) instead.
