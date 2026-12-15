---
bug_id: FRB95
binary: modbus
mcu: STM32F303RE
cwes: [CWE-125]
benchmarks: [FirmBenchDMA]
status: false_positive
summary: The USART1 idle handler sets modbusRxCount to 256 minus the DMA CNDTR value, so a modelled CNDTR above 256 wraps the frame length and the CRC check reads beyond SRAM, but the DMA channel is programmed with 256 and only counts down.
---

# Bug Description

When the USART1 line goes idle, `USART1_IRQHandler` stops DMA1 channel 5 and stores `256 - CNDTR` into the 16-bit `modbusRxCount`. The Modbus task then trusts this length: `modbusSlaveCheckCRC` reads the CRC bytes at `modbusRxTxBuffer[modbusRxCount - 1]` and `modbusRxTxBuffer[modbusRxCount - 2]` and passes `modbusRxCount - 2` to `modbusSlaveGetCRC`. If CNDTR is larger than 256, the subtraction wraps to a length such as 0xC100 and these reads run far past the 256-byte buffer and off the end of SRAM.

# False Positive Reason

`modbusSlaveStartReceiving` programs CNDTR with 256 and runs the channel in normal (non-circular) mode, so the counter only decreases from 256 towards zero and `modbusRxCount` stays between 0 and 256. The [STM32F303 reference manual (RM0316)](https://www.st.com/resource/en/reference_manual/rm0316-stm32f303xbcde-stm32f303x6x8-stm32f328x8-stm32f358xc-stm32f398xe-advanced-armbased-mcus-stmicroelectronics.pdf) describes this counter behaviour. A larger value only arises when the peripheral model returns an arbitrary value for the CNDTR read.
