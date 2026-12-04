---
bug_id: FRB01
binary: Gateway
mcu: STM32F103RB
cwes: [CWE-476]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: I2C_Slave_STOPF dereferences hi2c->hdmarx or hi2c->hdmatx without a NULL check when CR2.DMAEN is set, but this firmware never performs DMA-based I2C transfers, so that bit can only get set by direct MMIO/register fuzzing, not by any real code path.
---

# Bug Description

STM32 HAL's `I2C_Slave_STOPF`, on a slave STOP interrupt, checks whether
`I2Cx->CR2`'s `DMAEN` bit is set (an in-progress DMA transfer). If it is, it
reads the remaining DMA count to update `XferCount`: when the handle state is
`HAL_I2C_STATE_BUSY_RX` or `HAL_I2C_STATE_BUSY_RX_LISTEN` it dereferences
`hi2c->hdmarx` (the DMA receive handle), otherwise it dereferences
`hi2c->hdmatx` (the DMA transmit handle). Neither pointer is checked for
NULL.

# False Positive Reason

`hdmarx` and `hdmatx` are only ever populated by DMA-transfer functions (e.g.
`HAL_I2C_Master_Receive_DMA`), and this firmware never calls one — its I2C
driver only ever does interrupt-based transfers, confirmed by the complete
absence of any DMA-transfer-starter symbol in the compiled firmware (only
DMA abort/cleanup helpers are linked in). Since both handles stay unset, and
the `CR2.DMAEN` bit this path is gated on is likewise only ever set by those
same DMA functions, this whole path is unreachable through any real I2C bus
traffic — it only fires when something pokes the `CR2` register directly,
which real I2C protocol interaction with this firmware can't do.
