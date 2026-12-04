---
bug_id: FRB07
binary: utasker_USB
mcu: STM32F429ZI
cwes: [CWE-129, CWE-125]
benchmarks: [FirmBench]
status: false_positive
summary: fnMsgs and fnFlush share Driver.c's unchecked (driver_id-1)*20 table walk; for an out-of-range driver_id the "function pointer" read back is NULL or unrelated data, and the unconditional indirect call through it crashes.
---

# Bug Description

`fnMsgs` and `fnFlush` belong to the same uTasker driver-dispatch family and share one indirect-call site. Each derives `index = ((driver_id - 1) & 0xff) * 20`, adds that unchecked index to the fixed driver table, loads a word from the calculated record as a function pointer, and executes an unconditional indirect call through it.

An out-of-range identifier, such as the zero left in an unassigned MODBUS `SerialHandle`, does not always fail at the table read. If the calculated address falls inside mapped RAM, the load succeeds but returns ordinary data from an unrelated object. The dispatcher then treats that word as executable code. A zero word gives a NULL call; other values jump into data memory, an invalid instruction stream, or an unintended valid routine.

# False Positive Reason

Identifiers reaching `fnMsgs` are assigned by driver-registration code from a small fixed set. External protocol bytes do not directly control this internal identifier. Producing a value outside the registered set requires corruption or synthetic modification of task and queue state, so the invalid dispatch is not reachable through normal firmware inputs.
