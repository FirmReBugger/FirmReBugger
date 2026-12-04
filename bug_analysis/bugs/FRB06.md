---
bug_id: FRB06
binary: utasker_USB
mcu: STM32F429ZI
cwes: [CWE-129, CWE-125]
benchmarks: [FirmBench]
status: false_positive
summary: fnRead computes its driver-dispatch-table pointer as table_base+(driver_id-1)*20 with no bounds check; called with driver_id 0 (the BSS value of a MODBUS SerialHandle that has not been assigned yet), the index wraps to slot 255 far past the table and the loaded callback is NULL or unrelated data.
---

# Bug Description

`fnRead` is uTasker's generic driver-read dispatcher. It converts its one-based `driver_id` into a record offset with `((driver_id - 1) & 0xff) * 20`, adds that offset to the global driver-table base, reads the record's channel byte, loads the record's read callback, and calls it indirectly. Neither access validates the identifier against the table's actual entry count, and unlike `fnDriver` it does not even skip the `0xff` "no driver" sentinel.

When a MODBUS serial path reads from a port whose `SerialHandle` entry has not been assigned yet, the identifier is still its BSS value of zero. The subtraction wraps to slot 255, about 5 KB beyond the table. The loaded "callback" is whatever word lies there: zero gives a NULL call, any other value sends control into data or an invalid instruction stream.

# False Positive Reason

Normal port initialization assigns a registered, in-range driver identifier to `SerialHandle` before the MODBUS serial callbacks that read the port can run. A remote MODBUS request controls request data but does not assign the internal driver identifier. The zero identifier is only consumed when the emulator's round-robin interrupt injection runs a serial or timer callback ahead of that initialization, which the STM32F429ZI interrupt model does not do (see FW40 for the same ordering in the MODBUS build).
