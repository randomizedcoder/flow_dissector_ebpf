# flow_dissector_ebpf

Linux Flow Dissector ebpf collection

This repo has a collection of ebpf flow dissectors that are optimized for performance.

These are based on the work to do with this patch series
https://lore.kernel.org/netdev/20260716004357.3652679-1-dave.seddon.ca@gmail.com/

The kernel team wasn't keen to commit the optimized flow dissectors into the kernel, instead suggesting to use the ebpf version, so here they are.
