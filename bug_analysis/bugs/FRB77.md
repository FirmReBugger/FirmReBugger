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

The thread then copies the stale header into whatever `rx.buf` now holds. With NULL it computes the tail from address zero and `net_buf_simple_add` writes through a near-NULL pointer; with a foreign buffer it corrupts a packet that belongs to the ISR. The allocation and header copy must be done under an interrupt lock (or with the ISR fully masked) and must use the buffer the thread itself allocated.
