---
bug_id: FRB92
binary: zephyr-sam4s
mcu: ATSAM4S16C
cwes: [CWE-191, CWE-787]
benchmarks: [FirmBenchX]
status: confirmed
summary: The CVE-2021-3321 length check only covers the exact FRAG1 and FRAGN dispatch values, so a short frame with another fragment-range dispatch byte (such as 0xD0) enters the reassembly cache and fragment_remove_headers wraps its length into a huge memmove.
---

# Bug Description

`ieee802154_reassemble` (`subsys/net/l2/ieee802154/ieee802154_fragment.c`) sends every frame whose masked dispatch byte is `>= NET_6LO_DISPATCH_FRAG1` (0xC0) to `fragment_add_to_cache`. That includes the unassigned values 0xC8, 0xD0, 0xD8, 0xE8, 0xF0 and 0xF8 as well as FRAG1 (0xC0) and FRAGN (0xE0).

The fix for CVE-2021-3321 ([FW51](FW51.md)) added a drop in `fragment_add_to_cache` only when the type equals FRAG1 with fewer than 4 bytes or FRAGN with fewer than 5 bytes. `fragment_remove_headers` later strips 4 bytes from FRAG1 buffers and 5 bytes from every other buffer, then calls `memmove(frag->data, frag->data + hdr_len, frag->len - hdr_len)`. A frame with an unassigned fragment dispatch and fewer than 5 bytes therefore passes the fixed check and wraps the unsigned length. The resulting memmove overwrites the network buffer pool and kernel state, which faults (here as a BusFault inside `memmove`).

The FirmBenchX image applies the CVE-2021-3321 fix, so this is the remaining path to the same underflow. In the FirmBench image the check is removed altogether and the same crash is attributed to FW51.

# Reproduction

Send an 802.15.4 data frame whose 6LoWPAN payload is four bytes long and starts with dispatch 0xD0. Once its "datagram" is complete, `fragment_remove_headers` computes a length of 0xFFFFFFFF and `memmove` faults.
