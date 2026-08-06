# systemd units — load a dissector persistently

These units keep a flow dissector attached across reboots (and re-attach it if
it ever dies). Full walkthrough: [`../docs/systemd.md`](../docs/systemd.md).

| File | What it is |
|---|---|
| `flow-dissector@.service` | **Template** unit — the instance name is the shape: `systemctl enable --now flow-dissector@eth_ip`, `@vxlan`, … One file covers all 12 shapes. |
| `flow-dissector-eth_ip.service` | Concrete example: the basic eth+IP+TCP/UDP fast path. |
| `flow-dissector-vxlan.service` | Concrete example: VXLAN inner-flow descent. |
| `install.sh` | Installs the built loader + objects + template unit into `/usr/local` and `/etc/systemd/system`. |

## The model

The loader holds the attach for its whole lifetime (`--hold`) and detaches
cleanly on `SIGTERM`, so the unit is a long-running **`Type=simple`** service:
the dissector is attached exactly while the unit is *active*. `systemctl stop`
detaches it; `Restart=on-failure` re-attaches if the process dies.

## Quick install

From a built checkout (see [`../docs/non-deterministic-os.md`](../docs/non-deterministic-os.md)
to build on Fedora/Ubuntu, or use Nix):

```sh
make -C bpf                                               # build the objects
cargo build --release --manifest-path loader/Cargo.toml  # build the loader
sudo systemd/install.sh
sudo systemctl enable --now flow-dissector@eth_ip
```

Same commands on Fedora and Ubuntu. Runs as root by default; the template unit
carries a commented, capability-scoped (unprivileged) variant.

## The Nix way

If you use Nix you don't need these files — generate a unit with baked
`/nix/store` paths instead, or use the NixOS module. See the "The Nix way"
section of [`../docs/systemd.md`](../docs/systemd.md).
