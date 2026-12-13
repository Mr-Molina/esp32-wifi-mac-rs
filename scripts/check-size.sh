#!/usr/bin/env bash
set -euo pipefail

STRICT_BUDGET=0
for arg in "$@"; do
    case "$arg" in
        --strict-budget)
            STRICT_BUDGET=1
            ;;
        *)
            echo "ERROR: unknown argument '$arg' (supported: --strict-budget)" >&2
            exit 2
            ;;
    esac
done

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

RLIB="target/size-check/xtensa-esp32-none-elf/release/libesp32_wifi_mac.rlib"
SIZE_BIN="$(command -v xtensa-esp32-elf-size || true)"
OBJDUMP_BIN="$(command -v xtensa-esp32-elf-objdump || true)"

FLASH_LIMIT=153600 # 150 KiB
SRAM_LIMIT=49152   # 48 KiB

if [ -n "$SIZE_BIN" ]; then
    echo "=== Xtensa Release Section Sizes (esp32-wifi-mac, LTO off) ==="
    SIZE_OUT="$("$SIZE_BIN" --totals "$RLIB")"
    echo "$SIZE_OUT" | tail -n 5

    TOTAL_LINE="$(echo "$SIZE_OUT" | grep '(TOTALS)' | tail -n 1)"
    TEXT_BYTES="$(echo "$TOTAL_LINE" | awk '{print $1}')"
    DATA_BYTES="$(echo "$TOTAL_LINE" | awk '{print $2}')"
    BSS_BYTES="$(echo "$TOTAL_LINE" | awk '{print $3}')"
    SRAM_BYTES=$((DATA_BYTES + BSS_BYTES))

    echo "Flash (.text + .rodata + .iram1.text): ${TEXT_BYTES} / ${FLASH_LIMIT} bytes"
    echo "SRAM  (.data + .bss):                 ${SRAM_BYTES} / ${SRAM_LIMIT} bytes"

    if [ "$TEXT_BYTES" -gt "$FLASH_LIMIT" ]; then
        echo "ERROR: Flash budget exceeded (${TEXT_BYTES} > ${FLASH_LIMIT})" >&2
        exit 1
    fi
    if [ "$SRAM_BYTES" -gt "$SRAM_LIMIT" ]; then
        echo "ERROR: SRAM budget exceeded (${SRAM_BYTES} > ${SRAM_LIMIT})" >&2
        exit 1
    fi
else
    if [ "$STRICT_BUDGET" -eq 1 ]; then
        echo "ERROR: xtensa-esp32-elf-size not found under --strict-budget" >&2
        exit 1
    fi
    echo "WARNING: xtensa-esp32-elf-size not found; skipping budget check" >&2
    ls -lh "$RLIB"
fi

if [ -n "$OBJDUMP_BIN" ]; then
    echo "=== Xtensa IRAM ISR ELF Section & Relocation Audit ==="
    IRAM_DISASM="$("$OBJDUMP_BIN" -dr -j .iram1.text "$RLIB")"
    if [[ "$IRAM_DISASM" != *"wifi_mac_hard_isr"* ]]; then
        echo "ERROR: wifi_mac_hard_isr not found in .iram1.text" >&2
        exit 1
    fi

    # Extract relocations inside wifi_mac_hard_isr up to the next symbol or EOF.
    ISR_RELOCS="$(echo "$IRAM_DISASM" | awk '
        /wifi_mac_hard_isr>:/ { in_isr = 1; next }
        /^[0-9a-f]+ <.*>:/ && in_isr { exit }
        in_isr && /R_XTENSA_/ { print }
    ')"

    BAD_ISR_RELOCS="$(echo "$ISR_RELOCS" | grep -E '\.text([^.]|$)|panicking|len_mismatch_fail|slice_index' || true)"
    if [ -n "$BAD_ISR_RELOCS" ]; then
        echo "ERROR: wifi_mac_hard_isr has forbidden Flash (.text) relocations:" >&2
        echo "$BAD_ISR_RELOCS" >&2
        exit 1
    fi

    LIT_RELOCS="$("$OBJDUMP_BIN" -dr -j .iram1.text.literal "$RLIB" 2>/dev/null | grep "R_XTENSA_" || true)"
    BAD_LIT_RELOCS="$(echo "$LIT_RELOCS" | grep -E '\.text([^.]|$)|panicking|len_mismatch_fail|slice_index' || true)"
    if [ -n "$BAD_LIT_RELOCS" ]; then
        echo "ERROR: .iram1.text.literal has forbidden Flash (.text) relocations:" >&2
        echo "$BAD_LIT_RELOCS" >&2
        exit 1
    fi

    echo "OK: wifi_mac_hard_isr is in .iram1.text with zero .text Flash relocations."
else
    if [ "$STRICT_BUDGET" -eq 1 ]; then
        echo "ERROR: xtensa-esp32-elf-objdump not found under --strict-budget" >&2
        exit 1
    fi
    echo "WARNING: xtensa-esp32-elf-objdump not found; skipping IRAM relocation audit" >&2
fi
