---
bug_id: FRB32
binary: riot_gnrc_networking
mcu: CC2538NF53
cwes: [CWE-129, CWE-479, CWE-416]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: A received 802.15.4 frame whose length byte has the reserved bit 7 set makes cc2538_irq_handler peek the RX FIFO at an index of 128 or more; the failing RFCORE_ASSERT prints from interrupt context, and a contended ETHOS mutex then enqueues the interrupted IPv6 thread as a waiter while it is still runnable, leading to a spurious wakeup and use-after-free packet access.
---

# Bug Description

On a receive interrupt, `cc2538_irq_handler` reads the frame's CRC status with
`rfcore_peek_rx_fifo(rfcore_peek_rx_fifo(0))`. The inner call returns the
frame-length byte as stored in the RX FIFO. The CC2538 radio ignores bit 7 of
that byte when it filters and receives a frame, but it stores the byte
unchanged in the RX FIFO (CC2538 user guide SWRU319C, section 23.9.5.1). A
frame sent with that reserved bit set is accepted normally, and the outer call
receives an index of 128 or more. `rfcore_peek_rx_fifo` then fails its
`RFCORE_ASSERT(idx < CC2538_RF_FIFO_SIZE)` check.

`RFCORE_ASSERT_failure` calls `printf` from the interrupt. When the ETHOS output
mutex is already held by a thread, the mutex path inserts `active_thread`, the
thread the ISR interrupted, into the waiter list even though that thread has
not blocked and will resume when the interrupt returns.

The stale waiter entry lets a later unlock mark the still-runnable thread
pending a second time. If the thread is then waiting for a message, the
spurious wakeup resumes its event loop with stale message state and makes it
reuse a packet snippet that the send path already freed. Allocator metadata is
then read as packet fields and dereferenced.

Any device in radio range can send the frame. The rest of the chain needs the
ETHOS output mutex to be held by a thread when the frame arrives.

The other `RFCORE_ASSERT` sites (the `RFERRF` error flags in `isr_rfcoreerr`
and the RX/TX FIFO count checks) reach the same printing path only through
hardware error states that the radio does not produce from received frames.
Those are counted as FP_FRB31.
