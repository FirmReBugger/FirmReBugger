---
bug_id: FRB96
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-125]
benchmarks: [FirmBench]
status: false_positive
summary: RIOT's nRF52 errata check ftpan_32 reads the ROM-table identification register at 0xF0000FE0 during cpu_init; a rehosting memory map without that region turns the read into a boot-time HardFault whose diagnostics overflow the 512-byte ISR stack, but the register exists on the nRF52832.
---

# Bug Description

`cpu_init` calls `ftpan_32` to decide whether the workaround for nRF52 anomaly 32 is needed. The function reads the CoreSight ROM-table peripheral identification registers starting at `0xF0000FE0`. If that address is not mapped, the load raises a HardFault before the kernel starts. RIOT's `hard_fault_handler` then prints the fault diagnostics with `printf` from the 512-byte ISR stack at `0x20000000`, and the nested stdio calls push the stack below the start of SRAM.

# False Positive Reason

The ROM-table identification registers are part of the Cortex-M4 private peripheral space and are present on every nRF52832; Nordic's errata workarounds read them to identify the chip revision, as described in the [nRF52832 Errata](https://infocenter.nordicsemi.com/pdf/nRF52832_Rev_2_Errata_v1.7.pdf). The fault only arises when the emulator's memory map omits the `0xF0000000` region, so the firmware never gets past `cpu_init` and every resulting crash is an artefact of the rehosting configuration.
