# Build the loadable flow-dissector eBPF objects.
#
#   make            # build all 12 fast_flow_<encap>.bpf.o with clang -target bpf
#   make clean
#
# Needs clang/LLVM with the BPF target and the libbpf headers (bpf/bpf_helpers.h,
# bpf/bpf_endian.h). No other dependencies — the sources use only <bpf/*> and
# <linux/*> headers.
#
# BPF bytecode is architecture-neutral (the kernel JITs it at load time), so the
# same object loads on x86, arm64 and riscv. -D__TARGET_ARCH_* / -D__x86_64__
# only select the userspace *header view* of struct layouts, which is identical
# for the fixed network headers these objects touch; override ARCH/XCC for
# hermetic cross builds if you like.

XCC       ?= clang
HOST_ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/riscv64/riscv/')
ARCH      ?= $(HOST_ARCH)
XCFLAGS   ?= -std=gnu11 -g -O2

SHAPES := eth_ip vlan qinq mpls ipip gre pppoe vxlan geneve gtpu gue fou
OBJS   := $(addprefix fast_flow_,$(addsuffix .bpf.o,$(SHAPES)))

.PHONY: all clean
all: $(OBJS)

# NIX_HARDENING_ENABLE= disarms the Nix cc-wrapper, which otherwise injects
# -fzero-call-used-regs (unsupported for -target bpf). Harmless outside Nix.
fast_flow_%.bpf.o: fast_flow_%.bpf.c fast_flow_inner.h
	NIX_HARDENING_ENABLE= $(XCC) -x c -target bpf \
		-D__TARGET_ARCH_$(ARCH) -D__x86_64__ \
		-Wno-unused-command-line-argument \
		$(XCFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS)
