#!/usr/bin/env bash
set -euxo pipefail

# shellcheck source=/dev/null
source /recipe/benchmark.conf

SOURCE_DIR=/workdir/mbed-os
BUILD_DIR=/tmp/build
SAMPLE=BLE_GAP

mkdir -p "$HOME"

git config --global --add safe.directory '*'
git config --global user.name firmrebugger
git config --global user.email firmrebugger@localhost

cd "$SOURCE_DIR"
if [[ ! -d .git ]]; then
    git clone "$EXAMPLE_URL" .
fi
git reset --hard
git clean -ffd
git checkout --force "$EXAMPLE_COMMIT"
git submodule update --init --force --no-recommend-shallow
for patch in ${EXAMPLE_PATCHES:-}; do
    git apply "/tooling/patches/$patch"
done

cd mbed-os
git reset --hard
git clean -ffd
git checkout --force "$MBED_OS_COMMIT"
for commit in ${REVERT_COMMITS:-}; do
    git revert --no-commit "$commit"
done
for patch in ${MBED_OS_PATCHES:-}; do
    git apply "/tooling/patches/$patch"
done
for patch in ${PATCHES:-}; do
    git apply "/recipe/patches/$patch"
done

rm -rf "$BUILD_DIR" /out/*
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake "$SOURCE_DIR" -GNinja -DCMAKE_BUILD_TYPE=Develop -DMBED_TARGET=K64F
ninja "$SAMPLE"

cp "$BUILD_DIR/$SAMPLE/$SAMPLE.elf" "/out/$OUTPUT_ELF"
arm-none-eabi-objcopy -O binary "/out/$OUTPUT_ELF" "/out/${OUTPUT_ELF%.elf}.bin"
if [[ -n "${EARLY_RETURNS:-}" ]]; then
    python3 /tooling/patch_early_returns.py \
        "/out/$OUTPUT_ELF" "/out/${OUTPUT_ELF%.elf}.bin" $EARLY_RETURNS
fi
sha256sum "/out/$OUTPUT_ELF" "/out/${OUTPUT_ELF%.elf}.bin" > /out/SHA256SUMS
arm-none-eabi-size "/out/$OUTPUT_ELF"
