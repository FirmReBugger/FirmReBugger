---
bug_id: FRB08
binary: utasker_USB
mcu: STM32F429ZI
cwes: [CWE-129, CWE-125]
benchmarks: [FirmBench]
status: false_positive
summary: fnDriver computes its driver-table record as table_base+(driver_id-1)*20 with no bounds check; called from a MODBUS serial/timer callback with driver_id 0 (an unassigned SerialHandle), the index wraps to slot 255 and the loaded control callback is NULL or unrelated data.
---

# Bug Description

`fnDriver` handles generic driver-control operations. It returns early only for the explicit `0xff` sentinel. For every other identifier it loads the global `que_ids` driver-table base, computes `table_base + ((driver_id - 1) & 0xff) * 20`, reads the record's channel byte, loads the record's control callback, and calls it indirectly. Nothing checks that the selected record lies inside the table.

MODBUS serial callbacks (for example the RTS timer, reached from UART interrupt handlers) pass the port's `SerialHandle` byte to `fnDriver`. If that port has not been initialized yet, the byte is still its BSS value of zero. The subtraction wraps to slot 255 beyond the table, and the "callback" loaded from there is NULL or unrelated data, so the indirect call faults or transfers control into data.

# False Positive Reason

The callbacks that pass `SerialHandle` to `fnDriver` belong to serial and timer peripherals that the firmware configures, enables, and makes pending only after `fnInitialiseMODBUS_port` has assigned the registered driver identifier. A zero identifier is consumed only when the emulator's round-robin interrupt injection runs those callbacks ahead of that initialization, which the STM32F429ZI interrupt model described by [RM0090](https://www.st.com/resource/en/reference_manual/dm00031020-stm32f4xxx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf) does not do.
