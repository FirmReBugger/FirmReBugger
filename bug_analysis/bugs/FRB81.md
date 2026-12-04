---
bug_id: FRB81
binary: zephyr-bt
mcu: STM32L475VGT6
cwes: [CWE-617]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: bt_hci_cmd_send_sync asserts and halts when the controller does not answer a command within HCI_CMD_TIMEOUT; the halt is intended behaviour, and the FirmBench crash only exists because the benchmark makes arch_system_halt return.
---

# Bug Description

`bt_hci_cmd_send_sync` in `subsys/bluetooth/host/hci_core.c` queues a command and waits on a stack semaphore with `HCI_CMD_TIMEOUT`. If no Command Complete or Command Status for that command arrives, `k_sem_take` returns `-EAGAIN` and `BT_ASSERT_MSG(err == 0, ...)` raises a kernel oops that ends in `arch_system_halt`.

Under fuzzing the controller side of the SPI transport is entirely fuzzer-controlled, so most inputs never produce a matching response and reach this assertion. In FirmBench, `arch_system_halt` is patched to return, so the fatal-error path recurses through `z_fatal_error` until the stack runs into RAM below it, which is what produces the reported `z_fatal_error` write fault.

# False Positive Reason

Halting the Bluetooth host when the controller stops responding is the stack's designed failure mode, not a memory-safety defect. No state is corrupted before the assertion, and on the unmodified firmware the device stops cleanly in `arch_system_halt`. The crash seen in FirmBench is produced by the benchmark's early return in `arch_system_halt`.
