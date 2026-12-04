---
bug_id: FRB80
binary: zephyr-bt
mcu: STM32L475VGT6
cwes: [CWE-362, CWE-367]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The SPI HCI driver's receive thread keeps parsing the shared rxmsg buffer after releasing sem_busy, so a concurrent bt_spi_send transfer overwrites the packet type, event code and length mid-dispatch and the event is copied and routed using mixed data.
---

# Bug Description

`drivers/bluetooth/hci/spi.c` uses one global buffer, `rxmsg`, for every SPI transfer. `bt_spi_rx_thread` reads a controller packet into it while holding `sem_busy`, then releases `sem_busy` and only afterwards parses the packet: it switches on `rxmsg[0]`, allocates a host buffer with `bt_buf_get_evt`/`bt_buf_get_rx` using `K_FOREVER`, copies `rxmsg[EVT_HEADER_SIZE] + 2` (or the ACL length) bytes out of `rxmsg`, and finally re-reads `rxmsg[0]` and `rxmsg[1]` to choose between `bt_recv_prio` and `bt_recv`.

`bt_spi_send` also takes `sem_busy` only around its wake-up poll and releases it before the actual transmit, whose `bt_spi_transceive(buf->data, buf->len, rxmsg, buf->len)` writes the controller's reply into the same `rxmsg`. When the receive thread blocks in the buffer allocation or is preempted, a command transmit from the TX thread overwrites the packet that is being dispatched. The copied payload, its length and the final priority decision then come from a different packet than the one the buffer was allocated for.

A priority event (Command Complete/Status, Number of Completed Packets) allocated from the priority path can be handed to `bt_recv`, which trips `BT_ASSERT(!bt_hci_evt_is_prio(...))` in `hci_event` and halts, and a rewritten length byte copies a wrong amount of data into the event buffer. The receive thread must copy the packet out of `rxmsg` (or keep `sem_busy`) before releasing the lock, and `bt_spi_send` must hold `sem_busy` across its transfer.
