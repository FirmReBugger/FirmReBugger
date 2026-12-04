---
bug_id: HAL02
binary: contiki-6lowpan
mcu: CC2538SF53
cwes: [CWE-787]
cves: [CVE-2019-8359]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: store_fragment copies a subsequent 6LoWPAN fragment into a 110-byte reassembly slot without a maximum length check, so an oversized fragment overwrites the neighbouring frag_buf entries and the globals that follow the table.
---

# Bug Description

For each subsequent (FRAGN) 6LoWPAN fragment, `add_fragment` calls
`store_fragment`, which claims a free entry of the fixed `frag_buf` table and
copies the fragment payload into that entry's 110-byte data area. The copy
length is `packetbuf_datalen() - packetbuf_hdr_len` and is not compared with
`SICSLOWPAN_FRAGMENT_SIZE`.

A fragment carrying more than 110 bytes of payload therefore writes past its
slot into the following `frag_buf` entries and the data section after the
table. The overwrite does not fault at the copy; the firmware crashes later
when corrupted list or reassembly state is used, for example in `list_remove`.

The defect is reachable by any device that can send 6LoWPAN fragments to the
node; one oversized FRAGN fragment is enough.

Fuzzware reported this bug as crash #61 (`POC-max-size-check`) and filed it
with the fragmentation bugs fixed alongside CVE-2019-8359. The
truncated-fragment underflow at the same copy is HAL01.

# Source

Reported with HALucinator's 2019 Contiki-NG CVEs. Fixed in Contiki-NG commit
0a54352 (`len > SICSLOWPAN_FRAGMENT_SIZE` check in `store_fragment`).
