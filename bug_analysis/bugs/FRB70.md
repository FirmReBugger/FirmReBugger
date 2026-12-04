---
bug_id: FRB70
binary: hoverboard
mcu: STM32F103RC
cwes: [CWE-476, CWE-787]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: protocol_process_ReadValue follows a NULL parameter-table entry, takes its source pointer and length from the boot-memory alias of the vector table, and copies far past the caller's stack message.
---

# Bug Description

`protocol_process_ReadValue` indexes the parameter table with the incoming message code and dereferences the selected entry without checking it for NULL. Some codes, including the zero code that `line_generic_var` leaves in its cleared message, select an empty slot.

On the STM32F103RC the address range at zero aliases the boot Flash, so the NULL entry does not fault. Its `ptr` and `len` fields are read from vector-table words 0x10 and 0x14, which hold Flash handler addresses (0x080067d1 and 0x080067d3 in hover0508, 0x08008fa5 and 0x08008fa7 in hoverX). The copy loop compares the index with `len` as a signed integer, so it attempts to copy roughly 134 million bytes into the message `content` buffer. When the caller is `line_generic_var`, that buffer is a 258-byte `PROTOCOL_MSG3full` on the stack. The loop overwrites saved registers and return addresses above it and continues writing until it passes the end of SRAM at 0x2000C000 and faults.

The routine must reject a NULL table entry, and its callers must supply a valid parameter code.
