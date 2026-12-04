---
bug_id: HAL01
binary: contiki-6lowpan
mcu: CC2538SF53
cwes: [CWE-191, CWE-787]
cves: [CVE-2019-9183]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: store_fragment computes a subsequent 6LoWPAN fragment's length as packetbuf_datalen() - packetbuf_hdr_len without a minimum check, so a truncated fragment underflows the length and memcpy runs off the end of RAM (CVE-2019-9183).
---

# Bug Description

For each subsequent (FRAGN) 6LoWPAN fragment, `add_fragment` calls
`store_fragment`, which claims a free entry of the fixed `frag_buf` table and
copies the fragment payload into that entry's data area. The copy length is
`packetbuf_datalen() - packetbuf_hdr_len`, computed as a signed integer and
passed to `memcpy` with no lower bound.

A truncated fragment whose frame is shorter than the parsed 6LoWPAN headers
makes the length negative. `memcpy` treats it as a size close to 4 GiB and
copies until it faults on unmapped memory past the end of SRAM.

The defect is reachable by any device that can send 6LoWPAN fragments to the
node; one truncated FRAGN fragment is enough.

Fuzzware reported this bug as crash #60 (`POC-min-size-check`). The
oversized-fragment case at the same copy is HAL02.

# Source

CVE-2019-9183, reported by HALucinator. Fixed in Contiki-NG commit 0a54352
(`len < 0` check in `store_fragment`).
