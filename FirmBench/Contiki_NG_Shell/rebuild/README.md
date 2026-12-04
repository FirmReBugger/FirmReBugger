# Rebuilding contiki-ng-shell

SplITS never published a build script for this one — unlike every other
recipe in this benchmark, everything here was reconstructed from the binary
itself plus a real source checkout the user located on another machine
(`/home/user/internal_firmrebugger/contiki-ng`), which turned out to be
pinned at `release/v4.4` for the *other* Contiki-NG recipes and didn't
directly cover this target, but ruled out several early guesses.

```sh
./build.sh --verify
```

## What it is

`examples/libs/shell` (`CONTIKI_PROJECT = example`, `MODULES += os/services/shell`)
on `TARGET=cc2538dk`, at Contiki-NG commit `8518cbaff6a717d02444b686a75cdb240648fbf4`
(on the way to `release/v4.9`), with only `cc2538_norom.patch` applied — no `cc2538_read.patch`
or `transparent_mac.patch` like the other cc2538 recipes here.

## How the commit was pinned down

The checked-in ELF's `.comment` section reads
`GCC: (GNU Arm Embedded Toolchain 10.3-2021.10) 10.3.1 20210824 (release)`,
not the GCC 5.2.1 every other Contiki-NG recipe here was built with (the
toolchain baked into `contiker/contiki-ng:f823e6a1`). Tracing Contiki-NG's own
`tools/docker/Dockerfile` history to the commit that upgraded to that exact
toolchain version (`f4c4bb5a9d39`, "Updated gcc on Dockerfile") gave the
matching CI image tag: `contiker/contiki-ng:f4c4bb5a9` — note it's
**`linux/386`, not `linux/amd64`** (that CI image bundles an i386 host
toolchain), hence `PLATFORM=linux/386` here and nowhere else.

With the right toolchain, symbol-table comparison (`arm-none-eabi-nm -S`)
against candidate commits narrowed the source revision:

- `release/v4.4`/`v4.5` are ruled out: `os/dev/button-hal.c`'s
  `button_event_handlers` (plural, an array) only exists from commit
  `384f1cd39` onward, which lands in `release/v4.6`+.
- `release/v4.6`/`v4.8` are close but wrong: the built ELF is missing
  `mac_sequence_set_dsn`/`mac_sequence_init` as separate symbols, which only
  exist from commit `3fbf94d95` (2022-12-10) onward — after `v4.8`
  (2022-07-14) but before `v4.9` (2023-07-12, matching the SplITS paper's
  August 2023 publication).
- Dropping `cc2538_read.patch` (the reference's `read()` matches the stock
  232-byte DMA-based radio driver, not the ~48-byte simplified version that
  patch installs) is required at every candidate.
- `release/v4.9` itself is too new: it leaves six symbols (`cmd_rpl_set_root`,
  `dao_input`, `dio_input`, `frag_info`, `get_value`,
  `process_thread_tcpip_process`) a few bytes off, and its `cmd_rpl_set_root`
  has the `args == NULL` check that commit `a21b1d7c4` ("Check whether shell
  command line arguments have been provided", 2023-04-26) added. The
  reference has no such check, which is the bug `S06` hooks.
- The boot banner in the reference reads
  `Starting Contiki-NG-release/v4.8-625-g8518cbaff`, which names the commit
  exactly. It is before the S06 fix, and the clean (`-dirty`-free) describe
  string is reproduced with `MAKE_VARS=("RELSTR=release/v4.8-625-g8518cbaff")`.

With that commit and banner, `./build.sh --verify` reports a byte-identical
loadable image, and the built ELF is byte-identical to the checked-in one.
