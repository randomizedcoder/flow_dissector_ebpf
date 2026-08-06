#!/usr/bin/env bash
#
# install.sh — install the loader binary, the eBPF objects and the systemd
# template unit into system locations, so a dissector can be loaded
# persistently with `systemctl enable --now flow-dissector@<shape>`.
#
# Run it from a built checkout (see docs/non-deterministic-os.md for the
# per-distro build, or use Nix). It is idempotent — re-run after rebuilding
# to update the installed artifacts.
#
#   make -C bpf                                              # build the objects
#   cargo build --release --manifest-path loader/Cargo.toml  # build the loader
#   sudo systemd/install.sh
#   sudo systemctl enable --now flow-dissector@eth_ip
#
# Paths match flow-dissector@.service; override with env vars if you edit it:
#   BINDIR   (default /usr/local/bin)
#   OBJDIR   (default /usr/local/lib/flow_dissector_ebpf)
#   UNITDIR  (default /etc/systemd/system)

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

BINDIR="${BINDIR:-/usr/local/bin}"
OBJDIR="${OBJDIR:-/usr/local/lib/flow_dissector_ebpf}"
UNITDIR="${UNITDIR:-/etc/systemd/system}"

loader="$repo/loader/target/release/flow-dissector-loader"
if [[ ! -x "$loader" ]]; then
  echo "error: loader not built at $loader" >&2
  echo "  build it: cargo build --release --manifest-path loader/Cargo.toml" >&2
  exit 1
fi

objs=("$repo"/bpf/fast_flow_*.bpf.o)
if [[ ! -e "${objs[0]}" ]]; then
  echo "error: no objects found in $repo/bpf (build them: make -C bpf)" >&2
  exit 1
fi

if [[ "$(id -u)" != 0 ]]; then
  echo "error: run as root (writes to $BINDIR, $OBJDIR, $UNITDIR)" >&2
  exit 1
fi

echo "installing loader   -> $BINDIR/flow-dissector-loader"
install -D -m 0755 "$loader" "$BINDIR/flow-dissector-loader"

echo "installing objects  -> $OBJDIR/"
install -d -m 0755 "$OBJDIR"
install -m 0644 "${objs[@]}" "$OBJDIR/"

echo "installing unit     -> $UNITDIR/flow-dissector@.service"
install -D -m 0644 "$here/flow-dissector@.service" "$UNITDIR/flow-dissector@.service"

systemctl daemon-reload

echo
echo "done. Load a dissector persistently, e.g.:"
echo "  sudo systemctl enable --now flow-dissector@eth_ip   # basic fast path"
echo "  sudo systemctl enable --now flow-dissector@vxlan    # VXLAN inner descent"
echo "Check it:  systemctl status 'flow-dissector@eth_ip'  &&  sudo bpftool net show"
