---
bug_id: FRB99
binary: utasker_MODBUS
mcu: STM32F429ZI
cwes: [CWE-362, CWE-191]
benchmarks: [FirmBench]
status: confirmed
summary: The TTY driver's read path sends the XON byte through send_next_byte after fnGetBuf has re-enabled interrupts, so the task races the UART transmit interrupt on the same output queue, the character count underflows, and the next fnFillBuf copies far beyond the caller's buffer.
---

# Bug Description

`entry_tty` disables interrupts before reading from a receive queue and calls `fnGetBuf`, which re-enables them before it returns. When XON/XOFF flow control is configured and the receive queue has drained below its threshold, the read path then calls `send_next_byte` on the transmit queue to send XON, still with interrupts enabled.

`send_next_byte` checks that the transmit queue is not empty, writes the next byte to the UART and then decrements the queue's 16-bit character count with a separate read-modify-write. If the UART transmit interrupt runs in between and drains the queue through the same function, the task resumes, sends a byte the queue no longer holds and decrements the count from zero to 0xFFFF, leaving the read pointer ahead of the write pointer.

The next `fnFillBuf` on that queue uses the corrupted count to size its copy. The available space underflows, and the chunk passed to `uMemcpy` is far larger than the caller's data, so the copy reads past the caller's buffer and overwrites memory after the queue, faulting once it leaves SRAM. Concurrent console output and input with flow control enabled are enough to reach the race.
