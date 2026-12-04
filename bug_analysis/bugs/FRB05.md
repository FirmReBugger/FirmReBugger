---
bug_id: FRB05
binary: Soldering_Iron
mcu: STM32F103RB
cwes: [CWE-191]
benchmarks: [FirmBench]
status: false_positive
summary: Fuzz-injected I2C event handlers can decrement XferCount while HAL_I2C_Mem_Read is still running, so the blocking loop later wraps XferCount to 0xffff, but this depends on interrupt delivery and status-flag combinations that real STM32F103RB receive sequencing does not produce.
---

# Bug Description

`HAL_I2C_Mem_Read` sets both `XferSize` and `XferCount` to the requested byte count and runs a blocking receive loop with the condition `XferSize > 0`. Each branch of that loop, also selected by `XferSize`, stores a byte through `pBuffPtr` and decrements `XferSize` and `XferCount` together.

The interrupt-driven receive handlers `I2C_MasterReceive_BTF` and `I2C_MasterReceive_RXNE` decrement only `XferCount`. If one of them runs while the blocking read is still in progress, `XferCount` falls below `XferSize`, and a later decrement inside the blocking loop wraps the two-byte field to `0xffff`. The blocking loop itself still ends when `XferSize` reaches zero. The wrapped count instead affects later interrupt handlers: `I2C_MasterReceive_BTF` stores through `pBuffPtr` in every branch, and `I2C_MasterReceive_RXNE` keeps storing while the count is above three. Together with the stale `pBuffPtr` left behind by the blocking call (see FW19), this lets repeated handler invocations write past the caller's buffer.

# False Positive Reason

The blocking memory-read path polls status flags and never enables the I2C event or buffer interrupts (`I2C_CR2.ITEVTEN` / `ITBUFEN`), so the STM32F103RB cannot run the interrupt receive handlers while `HAL_I2C_Mem_Read` is in progress. The wrap requires those handlers to be delivered concurrently with peripheral status combinations that the receive sequencing documented in the [STM32F103x8/xB datasheet](https://www.st.com/resource/en/datasheet/stm32f103rb.pdf) and [RM0008](https://www.st.com/resource/en/reference_manual/rm0008-stm32f101xx-stm32f102xx-stm32f103xx-stm32f105xx-and-stm32f107xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf) does not produce.
