---
bug_id: FRB89
binary: contiki-snmp
mcu: CC2538SF53
cwes: [CWE-191, CWE-125]
benchmarks: [FirmBench]
status: confirmed
summary: snmp_ber_decode_integer and snmp_ber_decode_unsigned_integer consume up to four value bytes without checking the remaining input count, wrapping the unsigned buff_len and leaving the parser cursor beyond the packet for every later BER decode.
---

# Bug Description

In Contiki-NG 4.4 `os/net/app-layer/snmp/snmp-ber.c`, `snmp_ber_decode_integer` and `snmp_ber_decode_unsigned_integer` decode the type and length octets, reject only lengths above four, and then read `max(len, 1)` value bytes while decrementing `*buff_len` once per byte. Neither function compares the declared length, or even the single mandatory byte, against the bytes still left in the packet.

A request whose version or request-id INTEGER declares more value bytes than remain makes the decoder read past the received data and decrements the `uint32_t` remaining count through zero. Every later decoder on the same request sees a huge remaining count. That includes the `snmp_ber_decode_string_len_buffer` checks covered by [FW59](FW59.md). They then accept arbitrary lengths and advance the cursor far outside RAM, and the next `snmp_ber_decode_type` dereference faults.

This is a different function and a different missing check from CVE-2020-12141 (FW59). Contiki-NG's later SNMP rewrite (`snmp_packet_t`, present in 4.9) makes `snmp_ber_decode_unsigned_integer` check `snmp_packet->used` before consuming each byte and reimplements `snmp_ber_decode_integer` on top of it.

# Reproduction

Send an SNMP request whose sequence length leaves two bytes for the version INTEGER, encoded as `02 02 xx xx`. The tag and length octets use up the two counted bytes, and the two value bytes take the remaining count from 0 to -2. `snmp_ber_decode_string_len_buffer` then accepts a three-octet long-form length (0x30137f), and `snmp_message_decode` faults in `snmp_ber_decode_type` on the out-of-range cursor.
