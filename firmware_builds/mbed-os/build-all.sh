#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
for recipe in FirmBenchDMA/mbed-os-ble-gap FirmBenchX/mbed-os-ble-gap; do
    "$ROOT/$recipe/rebuild/build.sh" "$@"
done
