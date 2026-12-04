#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
for recipe in mbed-os-CVE-2024-48981 mbed-os-CVE-2024-48982 mbed-os-CVE-2024-48983 \
              mbed-os-CVE-2024-48985 mbed-os-CVE-2024-48986 mbed-os-ble-gap; do
    "$ROOT/FirmBenchDMA/$recipe/rebuild/build.sh" "$@"
done
