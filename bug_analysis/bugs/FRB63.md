---
bug_id: FRB63
binary: utasker_MODBUS
mcu: STM32F429ZI
cwes: [CWE-824]
benchmarks: [FirmBench]
status: false_positive
summary: The rehosting-only synthetic Ethernet path calls fnSimulateEthernetIn without checking the receive-descriptor base read from ETH_DMACHRDR, so a non-SRAM descriptor pointer makes it read descriptor fields through an invalid base and derive invalid packet-buffer accesses.
---

# Bug Description

The firmware includes a simulation-only input path in `fnApplication` that calls `fnSimulateEthernetIn` with a synthetic frame. The simulator loads the receive-descriptor base from the Ethernet DMA current-receive-descriptor register (`ETH_DMACHRDR`) and immediately reads descriptor fields through it. It does not verify that Ethernet setup has installed a descriptor ring.

If the register contains a value outside SRAM, the first descriptor-field read occurs through an invalid base and faults. Values obtained from such reads would also select the destination packet buffer passed to `uMemcpy`. In this rehosting configuration the register is a passthrough model that the firmware never writes before the call, so it reads as zero. The resulting NULL descriptor reads and writes hit the mapped `0x0`-`0xa000` region and do not fault; the zeroed descriptor gives a zero copy length. Only a non-NULL, non-SRAM base exposes the defect as a fault.

# False Positive Reason

A physical STM32F429ZI receive requires software to install a descriptor list and explicitly start Ethernet receive DMA before hardware can deliver a frame. Hardware cannot present a frame through an uninitialized descriptor base. Only the firmware's synthetic simulation path bypasses that sequencing, as opposed to the real receive process specified by [RM0090](https://www.st.com/resource/en/reference_manual/dm00031020-stm32f405-415-stm32f407-417-and-stm32f429-439-advanced-arm-based-32bit-mcus-stmicroelectronics.pdf).
