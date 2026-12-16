---
bug_id: FRB91
binary: riot_gnrc_networking
mcu: CC2538NF53
cwes: [CWE-617]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The DHCPv6 client asserts that every SOLICIT transmission succeeds, so a packet buffer exhausted by inbound traffic makes sock_udp_send return -ENOMEM and panics the node.
---

# Bug Description

`_solicit_servers` in `sys/net/application_layer/dhcpv6/client.c` sends the initial SOLICIT and each retransmission with `sock_udp_send` and follows every call with `assert(res > 0); /* something went terribly wrong */`. `sock_udp_send` returns a negative errno for ordinary runtime conditions. In particular `gnrc_pktbuf_add` cannot allocate the UDP payload snippet while the shared GNRC packet buffer is full and the call returns `-ENOMEM`.

The packet buffer is filled by received frames waiting in the IPv6, 6LoWPAN and reassembly queues. A neighbour that keeps sending traffic, or fragments that are never completed, can hold it full when the DHCPv6 retransmission timer fires. The assertion then calls `core_panic`, which halts this DEVELHELP build. Without assertions the client would simply retry on the next timeout.

# Reproduction

Flood the node with 6LoWPAN frames, for example unfinished fragments, so that the GNRC packet buffer stays exhausted while the DHCPv6 client is in the SOLICIT phase. The next SOLICIT transmission returns `-ENOMEM` and the node panics at `client.c:1252`.
