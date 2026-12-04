---
bug_id: FRB75
binary: RIOT_CCN_LITE
mcu: nRF52832
cwes: [CWE-476]
benchmarks: [FirmBench]
status: false_positive
summary: Synthetic RTC1 compare or overflow events enter the RTT interrupt handler, which calls a callback that this build never registers.
---

# Bug Description

The nRF5x RTT driver's `isr_rtc1` checks `EVENTS_COMPARE[0]` and `EVENTS_OVRFLW` and calls the stored alarm or overflow callback without checking it for NULL. This build links no caller of `rtt_set_overflow_cb`, so `overflow_cb` stays zero, and `alarm_cb` is zero until the first `rtt_set_alarm`. If either event flag is set while its callback is unset, the handler branches to address zero and faults.

# False Positive Reason

On the nRF52832 an RTC event is generated only when it is enabled in `EVTEN` or `INTEN`. `rtt_set_alarm` stores `alarm_cb` before setting `INTENSET` for `COMPARE0`, and the overflow event is never enabled because `rtt_set_overflow_cb` is not used. The hardware therefore cannot raise either event while its callback is NULL. Reaching the NULL call requires event flags synthesized independently of the enable registers, as described in the [nRF52832 Product Specification](https://infocenter.nordicsemi.com/pdf/nRF52832_PS_v1.8.pdf).
