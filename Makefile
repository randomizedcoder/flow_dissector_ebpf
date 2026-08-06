# Top-level convenience wrapper. Each component also builds on its own:
#   make -C bpf          # the 12 loadable eBPF objects
#   make -C bench        # benchmark_bpf + parity_test
#   cargo build --release --manifest-path loader/Cargo.toml
#
# Or hermetically with Nix (see flake.nix): nix build .#objects / .#bench / .#loader

.PHONY: all objects bench loader corpus clean

all: objects bench loader

objects:
	$(MAKE) -C bpf

bench:
	$(MAKE) -C bench

loader:
	cargo build --release --manifest-path loader/Cargo.toml

corpus:
	python3 corpus/gen/GEN.py

clean:
	$(MAKE) -C bpf clean
	$(MAKE) -C bench clean
	-cargo clean --manifest-path loader/Cargo.toml
	rm -f corpus/*.pcap examples/vxlan-descent/*.pcap
