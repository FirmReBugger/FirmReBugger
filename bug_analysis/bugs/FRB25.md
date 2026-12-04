---
bug_id: FRB25
binary: loramac
mcu: STM32WLE5JC
cwes: [CWE-476]
benchmarks: [FirmBench, FirmBenchX]
status: false_positive
summary: Join-accept processing reads the DevNonce through the LoRaMAC crypto context before it is initialized, but the observed NULL context requires synthetic RX completion before radio and stack initialization.
---

# Bug Description

`LoRaMacCryptoHandleJoinAccept` validates a join-accept frame and, before
computing its MIC, loads the device nonce with
`uint16_t nonce = CryptoNvm->DevNonce`. The global `CryptoNvm` context pointer
is not checked before this access.

If join-accept processing starts while `CryptoNvm` is still NULL, the field
access becomes a read at a small address and the firmware faults inside the
crypto routine.

# False Positive Reason

The normal startup sequence runs `LoRaMacCryptoInit`, which sets `CryptoNvm`,
before reception is enabled and before any join request is sent. Real radio
traffic cannot reach join-accept processing before that initialization. The
NULL context requires a synthetic receive-complete event injected ahead of
radio and stack initialization.
