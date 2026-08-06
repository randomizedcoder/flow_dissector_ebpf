# flow-dissector-loader

A small userspace loader that loads a `fast_flow_<encap>.bpf.o` object from this
repo and attaches it to a network namespace's `flow_dissector` hook.

It exists because attaching a `BPF_PROG_TYPE_FLOW_DISSECTOR` program is not the
same as a normal cgroup/tc attach, and the usual tools don't do it cleanly:

- The legacy `flow_dissector` attach targets the **caller's current** network
  namespace and requires `target_fd == 0` — passing a netns fd as the target
  returns `EINVAL`. This loader therefore `setns()`es into the requested netns
  (when `--netns` is given) and then calls `bpf_prog_attach(entry_fd, 0, …)`.
- It also fills the object's `jmp_table` PROG_ARRAY with the non-entry programs
  in declaration order (the tail-call targets), which a bare `bpftool prog load`
  does not do.

## Build

```sh
cargo build --release          # needs a system libbpf (>= 0.7) + libelf
# or, hermetically, from the repo root:
nix build .#loader
```

The crate links the system `libbpf` directly via a hand-written FFI shim
(`src/libbpf_sys.rs`) — no `libbpf-sys`/`libbpf-rs`, so it builds offline.

## Use

```sh
# Attach the VXLAN inner-flow dissector to the current netns and hold it
# attached until Ctrl-C (detaches cleanly on signal):
sudo ./target/release/flow-dissector-loader \
    --bpf ../bpf/fast_flow_vxlan.bpf.o --hold

# Attach into a named netns:
sudo ./target/release/flow-dissector-loader \
    --bpf ../bpf/fast_flow_vxlan.bpf.o --netns /var/run/netns/blue --hold
```

Options:

| flag | meaning |
|---|---|
| `--bpf, -b <obj>`      | fast-path object to load (required) |
| `--netns, -n <path>`   | netns to attach in (default: current) |
| `--slow-path, -s <obj>`| install a slow-path program into `jmp_table[CHAIN_DYNAMIC]` for fast-path misses |
| `--hold, -H`           | stay attached until SIGINT/SIGTERM, then detach |

Needs `CAP_NET_ADMIN` (run as root). Without `--hold` the program is attached and
then immediately detached on exit (useful just to prove it loads/attaches).

A fast-path miss returns `BPF_FLOW_DISSECTOR_CONTINUE`, so the kernel falls back
to its own software dissector — attaching one of these objects never drops
packets it doesn't recognise.
