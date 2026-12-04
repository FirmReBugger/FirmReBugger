---
bug_id: FRB76
binary: zephyr-nrf
mcu: nRF52840
cwes: [CWE-787]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The H4 UART driver's read_payload checks only the payload length against the receive buffer's tailroom before copy_hdr appends the 2-3 byte HCI event header, so a payload that exactly fills the tailroom overflows into the adjacent pool buffer's data.
---

# Bug Description

`read_payload` in `drivers/bluetooth/hci/h4.c` allocates `rx.buf` for an incoming HCI packet once its header has been parsed. It rejects the packet when `rx.remaining > net_buf_tailroom(rx.buf)`, where `rx.remaining` is the payload length taken from the controller-supplied header, and only afterwards calls `copy_hdr`, which appends the already-received header bytes (`rx.hdr_len`, two bytes for a normal event, three for an LE meta event) to the buffer.

The tailroom check therefore ignores the header bytes. A packet whose payload length equals the buffer's tailroom passes the check, `copy_hdr` consumes part of that tailroom, and `uart_fifo_read(h4_dev, net_buf_tail(rx.buf), rx.remaining)` then writes `rx.hdr_len` bytes past the end of the buffer's data area. `net_buf_add` only guards the length with a compiled-out assertion.

The RX pool data areas are contiguous, so the overflow overwrites the first bytes of the next buffer's data, typically the header of an event that is already queued on `rx.fifo`. The rewritten event code can turn a normal event into a priority event, which then trips `BT_ASSERT` in `hci_event`/`bt_recv_prio` (kernel oops), or produces inconsistent lengths that corrupt later buffer handling. The check must account for the header bytes, i.e. compare `rx.remaining + rx.hdr_len` with the tailroom before copying.
