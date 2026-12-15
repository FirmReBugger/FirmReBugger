---
bug_id: FRB90
binary: hoverboard
mcu: STM32F103RC
cwes: [CWE-822]
benchmarks: [FirmBench, FirmBenchX]
status: confirmed
summary: The ASCII read-memory command dereferences any address the sender supplies, so an address outside the STM32F103RC memory map raises a bus fault that escalates to HardFault and halts the controller.
---

# Bug Description

`line_read_memory` (`src/ascii_proto_funcs.c`) parses a hexadecimal address and a byte count from the serial command line. It then reads `len` bytes starting at that address with a plain byte load, and never checks the address against any memory region. The address and count both come straight from the UART stream.

The STM32F103RC maps boot-Flash aliasing at 0x00000000, Flash at 0x08000000 (256 KiB), system memory and option bytes at 0x1FFFF000, SRAM at 0x20000000 (48 KiB) and its bit-band alias, the peripheral and bit-band peripheral windows, and the Cortex-M3 private peripheral bus at 0xE0000000. A load from anywhere else, such as the 0xFFFFFFFF reached here, is a precise bus fault. The firmware does not enable a BusFault handler, so the fault escalates to HardFault and the motor controller stops responding.

This is separate from [FRB38](FRB38.md), which ignores a failed address conversion, and from [FRB46](FRB46.md), which only concerns low addresses inside the boot-Flash alias that do not fault on hardware.

# Reproduction

Send the ASCII protocol's read-memory command over UART with address `ffffffff` and a nonzero length. The first byte load at 0xFFFFFFFF faults.
