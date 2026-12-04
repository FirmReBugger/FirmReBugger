---
bug_id: FRB02
binary: Gateway
mcu: STM32F103RB
cwes: [CWE-476]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: I2C_ITError dereferences hi2c->hdmatx without a NULL check when CR2.DMAEN is set, but this firmware never performs DMA-based I2C transfers, so that bit can only get set by direct MMIO/register fuzzing.
---

# Bug Description

STM32 HAL's `I2C_ITError`, on an I2C error interrupt, checks the `DMAEN` bit
in `I2Cx->CR2`. If set, it clears the bit and then reads
`hi2c->hdmatx->State` to decide which DMA transfer to abort, with no check
that the DMA transmit handle is set (the `hdmarx` abort branch that follows
has the same missing check).

# False Positive Reason

`hdmatx` and `hdmarx` are only ever populated by DMA-transfer functions, and
none are linked into this firmware — this I2C driver never performs DMA
transfers at all. Since both handles stay unset for the program's entire
life, and the `CR2.DMAEN` bit this handler gates on can only become set by
directly writing to the MMIO register, no sequence of real I2C bus traffic
reaches this error-interrupt path.
