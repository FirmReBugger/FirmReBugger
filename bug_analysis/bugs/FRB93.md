---
bug_id: FRB93
binary: GPSTracker
mcu: ATSAM3X8E
cwes: [CWE-758]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: Serial_::accept's lock uses a STREX whose status and value registers are the same (strex r3, r3, [r6]); QEMU raises an undefined-instruction fault for this UNPREDICTABLE encoding, but the Cortex-M3 executes it, so the Hoedur HardFault in the USB interrupt does not occur on hardware.
---

# Bug Description

The Arduino SAM core's USB CDC `Serial_::accept` (called from `USB_ISR` when the OUT endpoint has data) guards its ring-buffer update with an exclusive load/store pair on a static `guard` variable. The CMSIS `__STREXW` helper in this core declares its result operand as `"=r"` rather than early-clobber `"=&r"`. The compiler therefore assigns the status result and the stored value to the same register, and emits `strex r3, r3, [r6]` (0x83f76 in the FirmBench image, 0x8405e in FirmBenchX).

ARMv7-M lists STREX with `Rd == Rt` as UNPREDICTABLE. QEMU's Thumb decoder, which Hoedur uses, deliberately raises UNDEFINED for these encodings. Inside the USB interrupt the resulting UsageFault escalates to HardFault, and Hoedur reports a crash at the STREX.

# False Positive Reason

The fault exists only in the emulator. The ATSAM3X8E's Cortex-M3 completes the store, and the Arduino Due's native USB serial port runs this exact code. Emulators with their own decoders behave like the hardware: under Fuzzware-Icicle the same firmware passes through the instruction and continues. The Raven therefore only triggers during Hoedur replay, where the fault was observed. It reports reached elsewhere, so it can't hide unrelated crashes from other fuzzers.
