# A short intro to Nix (for this repo)

You don't *have* to know Nix to use this repo — but with it, applying a flow
dissector is a **single command** on a fresh clone, with nothing to install or
configure by hand. This page gets you from "never used Nix" to that one command.

If you'd rather not use Nix at all, skip to the from-source path in
[`quickstart.md`](quickstart.md) (you provide `clang`, `libbpf`, `cargo`, etc.
yourself).

## What is Nix, and why does this repo use it?

[Nix](https://nixos.org) is a package manager that builds software in
**reproducible, isolated** environments. It downloads exact, content-hashed
versions of every dependency into `/nix/store/` and wires them together on demand
— so a build either works identically on every Linux machine or not at all ("no
more it-worked-on-my-machine").

For this repo that means: `sudo nix run .#apply-vxlan` fetches clang + libbpf,
compiles the eBPF object and the loader, and attaches the dissector — without you
installing a toolchain, matching library versions, or knowing any file paths. The
downloaded packages live only in `/nix/store` and never touch your system
packages.

> **Linux only.** These are Linux kernel flow dissectors, so the flake targets
> Linux (`x86_64`, `aarch64`, `riscv64`) only — there are no macOS builds.

## 1. Install Nix

Pick multi-user (recommended on most distros) or single-user:

```sh
# Multi-user (daemon):
bash <(curl -L https://nixos.org/nix/install) --daemon

# Single-user:
bash <(curl -L https://nixos.org/nix/install) --no-daemon
```

Official guide: <https://nix.dev/manual/nix/2.24/installation/>. The
[Determinate Systems installer](https://determinate.systems/posts/determinate-nix-installer/)
is a popular alternative that enables flakes for you.

### Video walkthroughs

| Distro | Video |
|--------|-------|
| Ubuntu | [Installing Nix on Ubuntu](https://youtu.be/cb7BBZLhuUY) |
| Fedora | [Installing Nix on Fedora](https://youtu.be/RvaTxMa4IiY) |

After installing, open a new terminal (so your shell picks up Nix).

## 2. Enable flakes

This repo is a **flake**, which is still a Nix "experimental" feature. Enable it
once:

```sh
mkdir -p ~/.config/nix
echo 'experimental-features = nix-command flakes' >> ~/.config/nix/nix.conf
```

(Or system-wide in `/etc/nix/nix.conf` with `sudo`.) If you skip this, prefix
every command with the flag instead:

```sh
nix --extra-experimental-features 'nix-command flakes' run .#apply-vxlan
```

More on flakes: <https://nixos.wiki/wiki/Flakes>.

## 3. Use it

```sh
git clone https://github.com/randomizedcoder/flow_dissector_ebpf
cd flow_dissector_ebpf

sudo nix run .#apply-vxlan      # attach the VXLAN inner-flow dissector
sudo nix run .#apply-eth-ip     # or the basic eth+IP+TCP/UDP fast path
sudo nix run .#apply -- gtpu    # generic form: any shape by name
```

Each holds the dissector attached until you press Ctrl-C, then detaches cleanly.
Attaching needs root, hence `sudo`.

## The three commands you'll see

| Command | What it does |
|---|---|
| `nix run .#<name>` | Build `<name>` if needed, then run it. This is the one-command apply (`.#apply-vxlan`, `.#gold-gate`, …). |
| `nix build .#<name>` | Build an artifact and leave a `result/` symlink to it (e.g. `.#objects` → the 12 `.bpf.o`). Doesn't run anything. |
| `nix develop` | Drop into a shell that has all the build tools (clang, libbpf, cargo, scapy, bpftools) so you can `make -C bpf`, `cargo build`, etc. by hand. |

`.#name` selects an *output* of this repo's flake. See the full list with:

```sh
nix flake show
```

## First run is slow, then instant

The first command downloads and/or builds dependencies — a few minutes. After
that everything is cached in `/nix/store`, so re-runs are essentially instant.
Nothing installs into `/usr`; to reclaim space later, run `nix-collect-garbage`.

## Where to go next

- [`quickstart.md`](quickstart.md) — the full worked example (with and without Nix)
  and how to verify the descent.
- [`design.md`](design.md) — why these dissectors are faster.
- [`performance.md`](performance.md) — the measurements.
