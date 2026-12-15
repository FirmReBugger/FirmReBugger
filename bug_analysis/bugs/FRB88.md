---
bug_id: FRB88
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-617]
benchmarks: [FirmBench]
status: false_positive
summary: NimBLE's ble_phy_rx asserts that PPI channel 21 is enabled right after ble_phy_rx_set_start_time enables it; a fuzzed PPI CHEN read-back fails the assertion, but on the nRF52832 CHEN reflects the preceding CHENSET write.
---

# Bug Description

When the link layer starts a scan, `ble_phy_rx_set_start_time` enables PPI channel 21 (RTC compare to RADIO RXEN) through `NRF_PPI->CHENSET` and then calls `ble_phy_rx`. After configuring the transceiver, `ble_phy_rx` asserts `NRF_PPI->CHEN & PPI_CHEN_CH21_Msk`. If the read-back reports the channel disabled, the assertion calls `_assert_panic`, RIOT's `core_panic` halts, and the emulator reports the `panic_arch` breakpoint as a HardFault.

# False Positive Reason

On the nRF52832, `CHENSET` and `CHEN` are views of the same channel-enable register: writing a one to `CHENSET` bit 21 sets `CHEN` bit 21, and nothing in the scan path clears it before the assertion. The [nRF52832 Product Specification](https://infocenter.nordicsemi.com/pdf/nRF52832_PS_v1.8.pdf) describes this register behaviour. The failing value only arises when the rehosting environment returns fuzz input for the `CHEN` read instead of modelling the PPI peripheral.
