---
bug_id: FRB84
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-617]
benchmarks: [FirmBench]
status: false_positive
summary: Synthetic RADIO DISABLED events without a preceding END event fail NimBLE's ble_phy_isr assertion, but the nRF52832 radio shortcuts used by NimBLE always raise END before DISABLED once a packet is in flight.
---

# Bug Description

NimBLE's nRF52 PHY interrupt handler `ble_phy_isr` (`nimble/drivers/nrf52/src/ble_phy.c`) handles `EVENTS_DISABLED` with `BLE_LL_ASSERT(NRF_RADIO->EVENTS_END || (phy_state == BLE_PHY_STATE_RX && !phy_rx_started))`. When the emulated radio reports `EVENTS_DISABLED` with `EVENTS_END` clear while transmitting or after reception started, the assertion calls `_assert_panic`. RIOT's `core_panic` then runs `ps()` from the interrupt stack, and the resulting `printf` overflows that stack, so the input ends in a MemManage fault inside `_printf_common`.

# False Positive Reason

NimBLE enables the `END_DISABLE` shortcut for transmission and for reception after the ADDRESS event, so the nRF52832 radio always raises `EVENTS_END` before it reaches the DISABLED state while a packet is in flight. The only DISABLED-without-END sequence on hardware is the wait-for-response timeout during RX before any address match, which the assertion explicitly allows. Reaching the assertion requires RADIO event registers synthesized independently of the radio state machine described in the [nRF52832 Product Specification](https://infocenter.nordicsemi.com/pdf/nRF52832_PS_v1.8.pdf).
