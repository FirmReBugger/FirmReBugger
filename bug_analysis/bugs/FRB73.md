---
bug_id: FRB73
binary: contiki-6lowpan
mcu: CC2538SF53
cwes: [CWE-787]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: IPHC extension-header decompression copies an attacker-controlled length into the selected IPv6 or first-fragment buffer without checking that the header fits, allowing an out-of-bounds write.
---

# Bug Description

While decompressing an IPHC packet, `uncompress_hdr_iphc` processes each
NHC-compressed extension header by reading a one-byte length from the packet
and copying that many bytes with
`memcpy((uint8_t *)exthdr + 2, hc06_ptr, len)`. The destination advances by the
rounded header length after every extension header, and the loop continues as
long as the packet chains further compressed extension headers.

No check compares the destination plus length with the end of the selected
buffer: `uip_buf` (1280 bytes) for unfragmented packets or
`frag_info[context].first_frag` (148 bytes) for a first fragment. A packet with
one large or several chained extension headers therefore writes past the
buffer and corrupts adjacent reassembly state or globals.

The defect is reachable by any device that can send 6LoWPAN frames to the
node.

# Source

The unfragmented case is fixed in Contiki-NG PR #972 (bounds check in
`uncompress_hdr_iphc`).
