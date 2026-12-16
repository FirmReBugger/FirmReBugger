# Rebuilding mbed-os-ble-gap (combined, FirmBenchX)

The FirmBenchDMA `mbed-os-ble-gap` recipe (all five GDMA Mbed-OS bugs, GD02-GD06,
in one `BLE_GAP` K64F image) without `EARLY_RETURNS`: `default_idle_hook` is
not patched to `bx lr`.

```sh
./build.sh --verify
```

The checked-in `../BLE_GAP.elf` was produced by this recipe (SHA-256 in
`checked-in.sha256`). Applying the `default_idle_hook` early return to it
reproduces every loadable byte of `FirmBenchDMA/mbed-os-ble-gap/BLE_GAP.elf`.
