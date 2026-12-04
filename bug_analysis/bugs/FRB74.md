---
bug_id: FRB74
binary: contiki-6lowpan
mcu: CC2538SF53
cwes: [CWE-787]
cves: [CVE-2019-8359]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: Fragment reassembly copies each stored fragment into uip_buf at an attacker-controlled offset without checking that offset plus length stays inside the 1280-byte buffer.
---

# Bug Description

When the last fragment of a packet arrives, `copy_frags2uip` copies every
stored fragment of the context into `uip_buf` with
`memcpy(UIP_IP_BUF + (offset << 3), frag_buf[i].data, frag_buf[i].len)`. The
offset is the 8-bit fragment offset from the FRAGN header, so the destination
can lie up to 2040 bytes into a 1280-byte buffer, and the copy adds up to 110
more bytes.

Neither the offset nor the total length is validated against
`sizeof(uip_buf)`, so a forged fragment offset writes attacker-supplied
fragment data beyond `uip_buf` into the globals that follow it.

The defect is reachable by any device that can send 6LoWPAN fragments to the
node: a fragment with a large offset followed by a completing fragment is
enough.

# Source

CVE-2019-8359, fixed in Contiki-NG PR #972.
