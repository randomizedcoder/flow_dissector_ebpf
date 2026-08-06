# Build the userspace benchmark + Gold-gate harness.
#
#   make                 # build benchmark_bpf and parity_test
#   make MAX_PACKETS=500000   # bigger corpora (raises the up-front calloc)
#   make clean
#
# Needs libpcap, libbpf, libelf and zlib development headers. No xdp2.
# Both tools run under BPF_PROG_TEST_RUN and require root/CAP_BPF to run.

CC          ?= cc
# MAX_PACKETS bounds an up-front calloc(MAX_PACKETS, sizeof(stored_packet));
# 64 KiB per slot, so keep it modest unless you have a large pcap and the RAM.
MAX_PACKETS ?= 4096
CFLAGS      ?= -std=gnu11 -O2 -g
CFLAGS      += -DMAX_PACKETS=$(MAX_PACKETS)
LIBS         = -lpcap -lbpf -lelf -lz

.PHONY: all clean
all: benchmark_bpf parity_test

benchmark_bpf: benchmark_bpf.c pcap_loader.h parity_schema.h
	$(CC) $(CFLAGS) -o $@ $< $(LIBS)

parity_test: parity_test.c pcap_loader.h
	$(CC) $(CFLAGS) -o $@ $< $(LIBS)

clean:
	rm -f benchmark_bpf parity_test
