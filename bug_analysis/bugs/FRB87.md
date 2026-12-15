---
bug_id: FRB87
binary: Soldering_Iron
mcu: STM32F103RB
cwes: [CWE-787]
benchmarks: [FirmBench]
status: false_positive
summary: Fuzz-injected I2C error or receive interrupts store data through pBuffPtr past the buffer of a blocking HAL_I2C_Mem_Write or HAL_I2C_Mem_Read, or through a NULL pBuffPtr before any transfer, but the STM32F103RB I2C interrupt sources are only enabled by the DMA transmit path, which never raises RXNE.
---

# Bug Description

`HAL_I2C_Mem_Write` and `HAL_I2C_Mem_Read` point `hi2c1.pBuffPtr` at the caller's buffer, which the `FRToSI2C`/`LIS2DH12` wrappers allocate as a one-byte stack local. `I2C_ITError` stores the data register through `pBuffPtr` and increments it on every error interrupt without comparing it against `XferSize`, and `I2C_MasterReceive_RXNE`/`I2C_MasterReceive_BTF` do the same while receiving. If these handlers ran repeatedly while a blocking transfer was in progress, the pointer would walk past the one-byte buffer and overwrite the wrapper's saved frame pointer and return address, so the wrapper returns to an arbitrary address.

This is distinct from [H01](H01.md) and [FW19](FW19.md), which cover handler writes through the pointer left behind after a blocking call has returned.

# False Positive Reason

Error-interrupt delivery on the STM32F103RB requires `I2C_CR2.ITERREN`, and event or buffer interrupts require `ITEVTEN`/`ITBUFEN`. The blocking memory-access functions poll status flags and never enable these sources, so the peripheral cannot invoke `I2C_ITError` or the receive handlers during the transfer. The same holds when no blocking transfer is in flight. Before the first transfer `pBuffPtr` is NULL, and the emulator can still deliver an error interrupt with a fuzzer-supplied `CR2.DMAEN` and `SR1.RXNE`, so `I2C_ITError` takes its receive-DMA abort path and stores the data register through NULL. On hardware only `HAL_I2C_Master_Transmit_DMA` sets `DMAEN` and enables the I2C interrupts, it sets `pBuffPtr` to its own buffer first, and a master transmitter never raises `RXNE`. The enable requirements are documented in [RM0008](https://www.st.com/resource/en/reference_manual/rm0008-stm32f101xx-stm32f102xx-stm32f103xx-stm32f105xx-and-stm32f107xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf).
