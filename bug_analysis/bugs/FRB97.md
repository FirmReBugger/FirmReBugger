---
bug_id: FRB97
binary: zephyr-nrf
mcu: nRF52832
cwes: [CWE-674]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: An SVCall exception injected while no SVC instruction executed makes z_arm_svc treat the interrupted frame as a kernel oops with a garbage reason, and the fatal-error path then recurses until the stack leaves SRAM, but the nRF52832 only takes SVCall for an svc instruction.
---

# Bug Description

In this build `z_arm_svc` reads the SVC number from the halfword before the stacked return address and handles every SVC as a kernel oops: it calls `z_do_kernel_oops`, which passes the stacked `r0` to `z_fatal_error` as the fatal-error reason. When the SVCall exception arrives while the interrupted code was not executing an `svc` instruction, the stacked `r0` holds an unrelated value such as a `memcpy` destination pointer. `z_fatal_error` and `k_sys_fatal_error_handler` then fault again on the same frame and re-enter the fatal-error path until the stack runs below the start of SRAM.

# False Positive Reason

On the Cortex-M4 the SVCall exception becomes pending only when an `svc` instruction executes, or when software sets `SHCSR.SVCALLPENDED`, which this firmware never does. The [ARMv7-M Architecture Reference Manual](https://developer.arm.com/documentation/ddi0403/latest/) describes this behaviour. The faulting frames return to ordinary code such as the H4 driver's `memcpy`, whose preceding halfword is not an `svc` encoding, so the exception was raised by the emulator's interrupt injection rather than by the firmware.
