---
bug_id: FRB86
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-617]
benchmarks: [FirmBench]
status: false_positive
summary: A fuzzer-supplied FICR device address whose 46 random bits are all zeros or all ones is rejected by ble_hs_id_set_rnd, failing nimble_riot_init's boot assertion, but nRF52832 parts ship with a factory-programmed random static address.
---

# Bug Description

During boot `nimble_riot_init` calls `ble_hs_util_ensure_addr`, which loads the controller's static random address through `ble_hw_get_static_addr`. That function copies `NRF_FICR->DEVICEADDR[0..1]` into the address and forces the two type bits to `0b11`. `ble_hs_id_set_rnd` then rejects any static random address whose remaining 46 bits are all zeros or all ones (Bluetooth Core v5.0, Vol 6, Part B, 1.3.2.1) and returns `BLE_HS_EINVAL`. `nimble_riot_init` asserts that the call succeeded, so the rejection panics the system and the emulator reports the `panic_arch` breakpoint as a HardFault.

# False Positive Reason

The FICR is a read-only information page that Nordic programs at the factory; `DEVICEADDR` holds a random 64-bit value and `DEVICEADDRTYPE` selects a random static address, as described in the [nRF52832 Product Specification](https://infocenter.nordicsemi.com/pdf/nRF52832_PS_v1.8.pdf). A production device never presents an erased (`0xFFFFFFFF`) or all-zero `DEVICEADDR`, so the rejected address only arises when the rehosting environment supplies FICR contents from fuzz input.
