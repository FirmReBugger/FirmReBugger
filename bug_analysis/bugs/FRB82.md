---
bug_id: FRB82
binary: riot_gnrc_networking
mcu: CC2538NF53
cwes: [CWE-476]
cves: [CVE-2025-66646]
benchmarks: [FirmBench]
status: confirmed
summary: gnrc_ipv6_ext_frag_reass strips the 8-byte IPv6 Fragment header with gnrc_pktbuf_mark without checking that any payload remains, so a fragment that ends right after its header leaves a payload snippet whose data pointer is NULL, which reassembly then dereferences.
---

# Bug Description

`gnrc_ipv6_ext_frag_reass` separates the Fragment header from the rest of the
packet with `gnrc_pktbuf_mark(pkt, sizeof(ipv6_ext_frag_t), ...)`. When the
packet ends immediately after the header (IPv6 payload length 8),
`gnrc_pktbuf_mark` marks the whole snippet: the remaining snippet keeps size 0
and its `data` pointer is set to NULL.

Reassembly does not check for that case. Depending on the fragment fields, the
empty snippet's NULL data is either copied into the reassembly buffer or
returned as a complete datagram and dereferenced by later processing.

Any node that can send IPv6 packets to the device can trigger it with one
packet: an IPv6 header with payload length 8 followed by a Fragment header.

# Source

CVE-2025-66646 (GHSA-v8gx-q9m6-5xm9). Fixed upstream in RIOT commit
8af2f50a7d ("gnrc_ipv6_ext_frag: disregard empty fragments"), which releases
the packet when `pkt->size == 0` after the header is marked.
