# Running a dissector persistently with systemd

Attaching a dissector by hand (`flow-dissector-loader --bpf … --hold`) lasts
only as long as that terminal. To keep one attached across reboots — and
re-attach it if it ever dies — run it as a systemd service. This works the
same on Fedora and Ubuntu (systemd is the same); only the build/install of the
binary and objects differs per distro (see
[`non-deterministic-os.md`](non-deterministic-os.md)).

## The model

The loader holds the attach for its **whole lifetime** (`--hold`) and detaches
cleanly when it receives `SIGTERM`. So the unit is a long-running
**`Type=simple`** service:

- the dissector is attached exactly while the unit is **active**;
- `systemctl stop` sends `SIGTERM` → the loader detaches cleanly;
- `Restart=on-failure` re-attaches if the process ever dies.

There is no "attach and exit" mode — nothing is pinned to bpffs — so keeping
the service running *is* what keeps the dissector loaded. That is a feature:
stopping the unit is a clean, complete teardown.

## The template unit (recommended)

[`systemd/flow-dissector@.service`](../systemd/flow-dissector@.service) is a
systemd **template**: the instance name after the `@` is the shape, so one file
loads any dissector.

```sh
sudo systemctl enable --now flow-dissector@eth_ip    # basic eth+IP+TCP/UDP
sudo systemctl enable --now flow-dissector@vxlan     # VXLAN inner descent
sudo systemctl enable --now flow-dissector@gtpu      # …any of the 12 shapes
```

`enable --now` both starts it now and arranges it to start on boot. Load more
than one shape by enabling more than one instance.

## Concrete units

If you prefer a plain, non-templated unit to copy and edit, two examples ship
ready to use:

- [`systemd/flow-dissector-eth_ip.service`](../systemd/flow-dissector-eth_ip.service)
  — the basic eth+IP+TCP/UDP fast path.
- [`systemd/flow-dissector-vxlan.service`](../systemd/flow-dissector-vxlan.service)
  — VXLAN inner-flow descent.

They are equivalent to `flow-dissector@eth_ip` / `flow-dissector@vxlan`.

## Install (Fedora & Ubuntu)

The units expect the loader binary and the objects at fixed paths:

| Artifact | Installed path |
|---|---|
| loader binary | `/usr/local/bin/flow-dissector-loader` |
| objects | `/usr/local/lib/flow_dissector_ebpf/fast_flow_<shape>.bpf.o` |

Build the artifacts (per-distro toolchain in
[`non-deterministic-os.md`](non-deterministic-os.md)), then run the helper —
it copies everything into place and installs the template unit:

```sh
make -C bpf                                               # build the objects
cargo build --release --manifest-path loader/Cargo.toml  # build the loader
sudo systemd/install.sh
sudo systemctl enable --now flow-dissector@eth_ip
```

Verify and manage it:

```sh
systemctl status 'flow-dissector@eth_ip'   # should be active (running)
sudo bpftool net show                       # lists an attached flow_dissector prog
journalctl -u 'flow-dissector@eth_ip'       # "attached; holding until SIGINT/SIGTERM"

sudo systemctl stop 'flow-dissector@eth_ip'      # detach now
sudo systemctl disable 'flow-dissector@eth_ip'   # don't start on boot
```

## Capabilities vs root

The committed units run as **root** by default (no `User=` line). That is the
reliable choice — root always has the privileges to load a BPF program and
attach it to the `flow_dissector` hook.

To run unprivileged instead, uncomment the capability block in
`flow-dissector@.service`:

```ini
User=flowdis
AmbientCapabilities=CAP_NET_ADMIN CAP_BPF
CapabilityBoundingSet=CAP_NET_ADMIN CAP_BPF
NoNewPrivileges=yes
```

`CAP_BPF` exists since kernel 5.8. On older kernels the BPF *load* may still
need `CAP_SYS_ADMIN`, and attaching into a non-default namespace (`--netns`)
needs `CAP_SYS_ADMIN` for `setns()`. If attach fails unprivileged, add
`CAP_SYS_ADMIN` or just run as root.

## The Nix way

With Nix you don't install anything by hand. Two options:

### 1. Generate a unit (any systemd distro)

`gen-systemd-unit` prints a `.service` with the loader and object baked in as
`/nix/store` paths:

```sh
nix run .#gen-systemd-unit -- eth_ip \
  | sudo tee /etc/systemd/system/flow-dissector-eth-ip.service
sudo systemctl daemon-reload
sudo systemctl enable --now flow-dissector-eth-ip
```

Pass loader flags through after the shape, e.g.
`nix run .#gen-systemd-unit -- vxlan --netns /var/run/netns/blue`.

> **GC-root caveat.** The baked store paths are not automatically protected
> from garbage collection by the generated unit. Pin them so a
> `nix-collect-garbage` can't delete a running service's binary:
> ```sh
> nix profile install .#loader .#objects
> ```

### 2. NixOS module (declarative)

On NixOS, add the flake's module and declare the service — the system profile
GC-roots the store paths for you (no caveat):

```nix
{
  imports = [ inputs.flow-dissector-ebpf.nixosModules.default ];

  services.flow-dissector-ebpf = {
    enable = true;
    shapes = [ "eth_ip" "vxlan" ];     # one systemd service per shape
    # netns = "/var/run/netns/blue";   # optional
  };
}
```

`nixos-rebuild switch` then brings up `flow-dissector-eth_ip.service` and
`flow-dissector-vxlan.service`, restarting them on failure and on boot.

## See also

- [`quickstart.md`](quickstart.md) — attach a dissector interactively first.
- [`non-deterministic-os.md`](non-deterministic-os.md) — build the loader and
  objects on Fedora / Ubuntu.
