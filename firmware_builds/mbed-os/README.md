# Mbed-OS BLE_GAP firmware rebuilds (GDMA targets)

This tooling rebuilds the Mbed-OS `BLE_GAP` (K64F, BlueNRG-2 over SPI DMA)
ELFs in `FirmBenchDMA` from source, following the recipe published in
GDMA's `gdma-experiments` repository (`src/04-finding-new-bugs/mbed-os`).

All builds start from `mbed-os-example-ble` at `711c5ca` with mbed-os at
`44dabfb` (all five CVE fixes applied), apply GDMA's three patches
(`fix_build.patch`, `disable_float.patch`, `bluetooth_dma_spi.patch`), and
then `git revert` the fix commits listed in the recipe's `REVERT_COMMITS`.

After linking, `patch_early_returns.py` patches each function in the recipe's
`EARLY_RETURNS` to `bx lr`. Every recipe patches `default_idle_hook`, the one
function GDMA's published configs skipped with a `handlers` entry. Patching
the binary instead keeps the GDMA configs free of `handlers`, so every fuzzer
runs the same firmware, as with the `EARLY_RETURNS` patches in `FirmBench`.
GDMA's configs also list `printf`, but the binary has no symbol by that name
(only `__wrap_printf`), so that entry never took effect and is not patched.

| Recipe | Reverted fixes | Bugs |
| ------ | -------------- | ---- |
| `FirmBenchDMA/mbed-os-CVE-2024-48981` | `2692df3` | GD02 |
| `FirmBenchDMA/mbed-os-CVE-2024-48982` | `8974db5` | GD03 |
| `FirmBenchDMA/mbed-os-CVE-2024-48983` | `8576b04` | GD04 |
| `FirmBenchDMA/mbed-os-CVE-2024-48985` | `92df629` | GD05 |
| `FirmBenchDMA/mbed-os-CVE-2024-48986` | `44dabfb` | GD06 |
| `FirmBenchDMA/mbed-os-ble-gap` | all five, newest first | GD02-GD06 |

`mbed-os-ble-gap` is the combined target: one binary that contains all five
GDMA Mbed-OS bugs, like the combined Zephyr/Contiki targets in `FirmBench`.
The five reverts apply cleanly on top of each other. `784417f` (an unrelated
OOB-read fix that landed in the same window) stays applied in every build.

Build and verify everything:

```sh
./firmware_builds/mbed-os/build-all.sh --verify
```

Build one target from its own directory:

```sh
cd FirmBenchDMA/mbed-os-ble-gap/rebuild
./build.sh --verify
```

The build runs inside `ghcr.io/armmbed/mbed-os-env` pinned by digest (the
same image GDMA used), with the source mounted at `/workdir/mbed-os` and the
build directory at `/tmp/build` exactly as upstream, so that embedded paths
match. The first build clones the example and the full mbed-os history into
`cache/` (several GB); later builds reuse it. CMake also creates a Python venv
and downloads its requirements, so the build needs network access.

`--verify` compares every file-backed `PT_LOAD` byte with the checked-in ELF
(full-file hashes differ because of DWARF). All six recipes reproduce their
checked-in ELF byte for byte, early returns included. `--install` replaces the checked-in ELF only
after that comparison succeeds.

If you change a recipe and install a new ELF, regenerate the GDMA
`config.yml` symbols/memory map (`fuzzware genconfig BLE_GAP.elf` inside the
GDMA image, then drop the `is_entry` key and keep the hand-written
`exit_at`/`interrupt_triggers` block; add no `handlers`) and re-check every raw
address in `bug_descriptor.c`.

`cleanup.sh` removes the source cache and tagged Docker image, but keeps the
recipes and build outputs.
