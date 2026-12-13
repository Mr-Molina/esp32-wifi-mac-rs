#!/usr/bin/env bash
set -euo pipefail

if [ -f "$HOME/export-esp.sh" ]; then
    # shellcheck source=/dev/null
    source "$HOME/export-esp.sh"
fi

cargo build \
    --target xtensa-esp32-none-elf \
    -Zbuild-std=core,alloc \
    -p esp32-wifi-mac \
    --release \
    --config 'profile.release.lto=false' \
    --target-dir target/size-check

SIZE_BIN="$(command -v xtensa-esp32-elf-size || true)"
if [ -n "$SIZE_BIN" ]; then
    echo "=== Xtensa Release Section Sizes (esp32-wifi-mac, LTO off) ==="
    "$SIZE_BIN" --totals target/size-check/xtensa-esp32-none-elf/release/libesp32_wifi_mac.rlib \
        | tail -n 5
else
    ls -lh target/size-check/xtensa-esp32-none-elf/release/libesp32_wifi_mac.rlib
fi
