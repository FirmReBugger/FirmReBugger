#!/usr/bin/env bash
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rm -rf "$HERE/cache"
if command -v docker >/dev/null \
   && docker image inspect firmrebugger/mbed-os-build:gdma >/dev/null 2>&1; then
    docker image rm firmrebugger/mbed-os-build:gdma
fi
echo "Removed Mbed-OS source cache and tagged build image; rebuild/out artifacts remain."
