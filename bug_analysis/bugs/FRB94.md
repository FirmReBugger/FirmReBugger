---
bug_id: FRB94
binary: riot_gnrc_networking
mcu: CC2538NF53
cwes: [CWE-125, CWE-617]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The SFR first-fragment forwarding path treats the bytes after an uncompressed-IPv6 dispatch as a full IPv6 header without checking that 40 bytes are present, so a short fragment trips the header-size assertion in gnrc_sixlowpan_frag_vrb_from_route (or, without asserts, reads the destination address past the fragment).
---

# Bug Description

When `gnrc_sixlowpan_frag_sfr` receives the first RFRAG of a datagram whose payload starts with the uncompressed-IPv6 dispatch (`SIXLOWPAN_UNCOMP`), it calls `_forward_uncomp` (`sys/net/gnrc/network_layer/sixlowpan/frag/sfr/gnrc_sixlowpan_frag_sfr.c`). That function builds a temporary snip whose data is the byte after the dispatch and whose size is `pkt->size - sizeof(sixlowpan_sfr_rfrag_t) - 1`. For page 0 it reads `ipv6_hdr->hl` and labels the snip `GNRC_NETTYPE_IPV6`, then passes it to `gnrc_sixlowpan_frag_vrb_from_route`, which looks up a route for the header's destination address.

Nothing checks that the fragment actually holds a 40-byte IPv6 header. `gnrc_sixlowpan_frag_vrb_from_route` has `assert(hdr->size >= sizeof(ipv6_hdr_t))`, so a shorter first fragment panics this DEVELHELP build (here the snip was 20 bytes). With assertions disabled, the hop-limit read and the 16-byte destination read at offsets 24–39 run past the received fragment in the packet buffer.

# Reproduction

Send an SFR RFRAG with sequence number 0 whose payload is the uncompressed-IPv6 dispatch byte followed by fewer than 40 bytes. The node asserts in `gnrc_sixlowpan_frag_vrb_from_route` (`gnrc_sixlowpan_frag_vrb.c:128`).
