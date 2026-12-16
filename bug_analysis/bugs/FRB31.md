---
bug_id: FRB31
binary: riot_gnrc_networking
mcu: CC2538NF53
cwes: [CWE-1246]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: Synthetic CC2538 RF event or error flags that contradict the driver's radio state reach the RF driver's assertions from interrupt context, where the diagnostics exhaust the ISR stack or block on the ETHOS output mutex.
---

# Bug Description

`cc2538_irq_handler` checks every RF event against the driver's software radio state. Events delivered while the radio is idle, `TXDONE` outside `CC2538_STATE_TX_BUSY`, `TXACKDONE` outside `CC2538_STATE_TX_ACK`, and `SFD` in a state that cannot start a reception or transmission are all treated as impossible and branch to the same assertion path.

The assertion invokes panic diagnostics inside the RF interrupt context. Those diagnostics enumerate tasks and format output through the debug transport. Their nested calls exceed the small interrupt stack, so a later function prologue pushes below the stack boundary. The observable memory fault is therefore a consequence of panic processing after the impossible radio-state combination.

The RF core's own `RFCORE_ASSERT` checks behave the same way. `isr_rfcoreerr` asserts that the `RXUNDERF`, `TXOVERF`, `TXUNDERF` and `STROBE_ERR` error flags are clear, and the FIFO byte helpers assert on the RX and TX FIFO counts. The radio HAL's `_read` (`cc2538_rf_radio_ops.c`) also asserts that `RXFIFOCNT` is nonzero when the netif thread reads a frame after `RX_DONE`. An `RXPKTDONE` delivered between `TXDONE` and the SubMAC's transmit confirmation moves the driver from `CONFIRM_TX` to `READY`, so `_confirm_op` returns `-EAGAIN` and the SubMAC's `assert(res >= 0)` fires; during a transmission the radio is either off or has its RX chain disabled, so no frame can complete there. Likewise, an `RXPKTDONE` requesting an ACK after the SubMAC has turned the radio off (`set_idle` issues `ISRFOFF`) leaves the driver in `TX_ACK`, so the following `set_rx` returns `-EBUSY` and the SubMAC asserts. A failing check prints from interrupt context, and if the ETHOS output mutex is held it corrupts the mutex waiter list in the same way as FRB32.

# False Positive Reason

The CC2538 radio raises these events only as a result of operations the driver starts, and the driver moves its state before starting each operation: `TXDONE` follows a transmission begun in the transmit-busy state, `TXACKDONE` follows an acknowledgement sent in the ACK state, and `SFD` occurs only while receiving or transmitting. Any combination that reaches the assertion requires event bits synthesized independently of the radio operation. The `RFERRF` underflow, overflow and strobe errors, and FIFO counts that disagree with the data the driver reads or writes, are likewise produced only by driver misuse of the FIFOs and command strobes, which this driver does not do. A received frame cannot set them; the one assertion a frame can reach is the RX FIFO index check described in FRB32. The event contract is documented in the [CC2538 user guide](https://www.ti.com/lit/ug/swru319c/swru319c.pdf).
