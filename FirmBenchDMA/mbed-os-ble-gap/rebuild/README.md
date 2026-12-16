# Rebuilding mbed-os-ble-gap (combined)

One Mbed-OS `BLE_GAP` (K64F) image containing all five GDMA Mbed-OS bugs
(GD02-GD06, CVE-2024-48981/48982/48983/48985/48986). It is the GDMA recipe
from `firmware_builds/mbed-os` with every fix commit reverted at once, newest
first:

- `44dabfb` CVE-2024-48986
- `8974db5` CVE-2024-48982
- `92df629` CVE-2024-48985
- `8576b04` CVE-2024-48983
- `2692df3` CVE-2024-48981

```sh
./build.sh --verify
```

The checked-in `../BLE_GAP.elf` was produced by this recipe, including the
`default_idle_hook` early return (SHA-256 in `checked-in.sha256`).

`hciTrSerialRxIncoming` is the only hooked function whose code differs from
GDMA's published single-CVE builds, because three of the fixes touch it. The ravens in
`../bug_descriptor.c` were re-placed against this binary's disassembly. The
other hooks (`hciEvtProcessCmdCmpl`, `hciEvtParseVendorSpec`, `WsfMsgAlloc`,
`WsfMsgDataAlloc`) are instruction-for-instruction the same as in the
single-CVE builds; only their addresses moved.
