# Provenance

- Recipe: `https://github.com/fuzzware-fuzzer/gdma-experiments`, commit
  `83e3ac36e2f51ab84e5049b0392fd79a84346edc`,
  `src/04-finding-new-bugs/mbed-os` (patches copied verbatim into `patches/`)
- Application: `https://github.com/mbed-ce/mbed-os-example-ble` at
  `711c5ca0ae6ba0253730db9d481b8f1462fd24e9`
- mbed-os (submodule): `https://github.com/mbed-ce/mbed-os` at
  `44dabfb15d17526ec5cab31965cc3d593c8e98b2`
- Build image: `ghcr.io/armmbed/mbed-os-env@sha256:302695f5fd9aeb3912f5ed1b9b2e3d6266d9ed8e9c6bfe29f70b77fe20ffced4`
  plus `python3-venv`
- Paper: GDMA (Scharnowski et al., USENIX Security 2025)

Fix commits (mbed-os):

| CVE | Commit | Upstream title |
| --- | ------ | -------------- |
| CVE-2024-48981 | `2692df35dbbcfc8e53cf3f17b1a604422a47202c` | Set the stateRx variable to HCI_RX_STATE_IDLE when an invalid HCI packet type is detected (#374) |
| CVE-2024-48982 | `8974db5f9a9a243c0768338ff2b38ef9bd86a928` | Cordio BLE: Fix two integer overflows (#386) |
| CVE-2024-48983 | `8576b0406ca39739afec9c63f6fdc2addfe79741` | Cordio BLE: Fix integer overflows (#388) |
| CVE-2024-48985 | `92df6292cf3ea36dcb5155ce7a75d8787a255f7a` | Codrio BLE: ignore packet if data allocation fails (#384) |
| CVE-2024-48986 | `44dabfb15d17526ec5cab31965cc3d593c8e98b2` | Cordio BLE: Dynamically calculate message length (#385) |

GDMA published one binary per CVE, each with a single fix reverted. This
benchmark instead ships one combined binary with all five fixes reverted
(`FirmBenchDMA/mbed-os-ble-gap`), like the combined Zephyr/Contiki targets in
`FirmBench`.
