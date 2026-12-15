---
bug_id: FRB77
binary: zephyr-nrf
mcu: nRF52840
cwes: [CWE-362]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The H4 driver's rx_thread allocates rx.buf and then re-reads the shared rx state to copy the header, while the UART ISR can complete or restart the same packet in between, so copy_hdr runs on a NULL or foreign buffer.
---

# Bug Description

When `read_payload` cannot allocate a receive buffer from interrupt context it disables the RX interrupt and defers to `rx_thread`. The thread then executes `rx.buf = get_rx(K_FOREVER)`, checks the tailroom, and calls `copy_hdr(rx.buf)`, re-reading the global `rx.buf` for the copy. None of this is protected against the UART ISR.

Disabling the RX interrupt does not stop RX processing: `bt_uart_isr` is also entered for TX interrupts and calls `process_rx` whenever `uart_irq_rx_ready` reports pending data. Between the thread's store of `rx.buf` and its `copy_hdr`, the ISR can therefore consume the newly published buffer, finish the packet, hand it to the host and reset `rx.buf` to NULL (or allocate a new buffer for the next packet).

The thread then copies the stale header into whatever `rx.buf` now holds. With NULL it computes the tail from address zero and `net_buf_simple_add` writes through a near-NULL pointer; with a foreign buffer it corrupts a packet that belongs to the ISR. The window extends into the call itself: if the ISR completes the packet after the thread has loaded `rx.buf` but before `copy_hdr` runs, the buffer has already been queued and `reset_rx` has zeroed `rx.hdr_len`. `copy_hdr` then appends nothing, and the host receives an HCI event without its header, which fails `BT_ASSERT(buf->len >= sizeof(*hdr))` in `hci_event`. Because `read_payload` copies the header only into buffers it allocates itself, a buffer the thread has published but not yet filled is also consumed headerless when the ISR finishes the packet, and the ISR may dispatch it to `bt_recv_prio` before the thread runs again. If the ISR instead reads the payload into the still-empty buffer just before the thread's header append, the header lands after the payload, and the host dispatches on a payload byte as the event code (for example failing the `BT_HCI_EVT_FLAG_RECV` assertion in `hci_event`). If the ISR runs after `net_buf_simple_add_mem` has reserved the header space but before its `memcpy`, the ISR appends the payload behind that space, queues the packet and starts reading the next header into `rx.hdr`; the thread then copies the next packet's header into the queued buffer, and the host dispatches on the wrong event code. The race also starts earlier: the thread tests `rx.have_hdr && !rx.buf` before blocking in `get_rx`. If the ISR meanwhile allocates its own buffer, completes that packet and starts reading the next header, the thread publishes its buffer into the new packet and copies a stale header while `rx.have_hdr` is still false. When the new header completes, `read_header` appends it to the same buffer, so the host parses the stale event code; for a priority event this fails `BT_ASSERT(bt_hci_evt_is_prio(hdr->evt))` in `bt_recv_prio`. The allocation and header copy must be done under an interrupt lock (or with the ISR fully masked) and must use the buffer the thread itself allocated.
