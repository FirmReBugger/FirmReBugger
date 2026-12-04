# Rebuilding contiki-ng-shell (X)

Same recipe as `FirmBench/Contiki_NG_Shell` (`examples/libs/shell`,
commit `8518cbaff`, `cc2538_norom.patch` only — see that recipe's README for how
the exact commit and toolchain were pinned down) with one difference: no
`EARLY_RETURNS`. `fade` keeps its real body instead of being patched to
`bx lr`. `lpm_enter` is never patched in either variant of this binary,
unlike every other cc2538 recipe here.

```sh
./build.sh --verify
```

The X reference was built with debug info (`-ggdb`, Contiki-NG's `DEBUG=1`)
in a different source and toolchain directory, so `MAKE_VARS` also sets
`DEBUG=1` and maps the build paths back with `-fdebug-prefix-map`.
`./build.sh --verify` reports a byte-identical loadable image. The full ELF
still differs in 30 bytes of DWARF line numbers for `startup-gcc.c`: the
reference used a hand-edited copy of that file with a slightly different
layout instead of `cc2538_norom.patch`. The generated code is the same.
