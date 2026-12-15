---
bug_id: FRB85
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-121, CWE-787]
benchmarks: [FirmBench]
status: confirmed
summary: l2util_addr_from_str writes one byte per hex pair of a shell-supplied link-layer address with no length limit, overflowing the 8-byte stack buffers in the ccnl_fib and ifconfig set addr handlers and overwriting their saved return addresses.
---

# Bug Description

`l2util_addr_from_str` (`sys/net/link_layer/l2util/l2util.c`) parses a colon-separated hexadecimal string by walking it from the end and storing one byte per hex pair into `out`, incrementing the output pointer for every pair without comparing it against any capacity. Its documentation requires `out` to hold `GNRC_NETIF_L2ADDR_MAXLEN` (8) bytes, but nothing enforces it.

Both shell callers in this build pass an 8-byte stack array. `_intern_face_get`, used by `ccnl_fib add <prefix> <addr>`, parses into `relay_addr[MAX_ADDR_LEN]` and then copies `addr_len` bytes from it into a `sockunion` on the same frame. `_netif_set_addr`, used by `ifconfig <if> set addr <addr>`, parses into an 8-byte local before calling `netif_set_opt`. A shell argument with more than eight hex pairs therefore writes past the buffer into the saved registers, and the handler's `pop {..., pc}` returns to an attacker-controlled address. Because bytes are stored as they are parsed, an over-long argument that later hits a non-hex character still overflows the buffer even though the parser then returns 0, so the handler takes its error return through the corrupted frame.

# Reproduction

On the RIOT shell, run `ccnl_fib add /a 11:22:33:44:55:66:77:88:99:aa:bb:cc` (or `ifconfig <if> set addr` with the same address). The parser returns a length of 12 and the handler faults on return.
