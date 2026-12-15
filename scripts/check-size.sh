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

    TOTAL_LINE="$(echo "$SIZE_OUT" | grep '(TOTALS)' | tail -n 1 || true)"
    if [ -z "$TOTAL_LINE" ]; then
        echo "ERROR: failed to locate '(TOTALS)' line in ${SIZE_BIN} --totals output" >&2
        exit 1
    fi
    TEXT_BYTES="$(echo "$TOTAL_LINE" | awk '{print $1}')"
    DATA_BYTES="$(echo "$TOTAL_LINE" | awk '{print $2}')"
    BSS_BYTES="$(echo "$TOTAL_LINE" | awk '{print $3}')"
    if ! [[ "$TEXT_BYTES" =~ ^[0-9]+$ && "$DATA_BYTES" =~ ^[0-9]+$ && "$BSS_BYTES" =~ ^[0-9]+$ ]]; then
        echo "ERROR: unexpected non-numeric section sizes in '(TOTALS)' line: '${TOTAL_LINE}'" >&2
        exit 1
    fi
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
    python3 - "$RLIB" "$OBJDUMP_BIN" <<'PYEOF'
import re
import subprocess
import sys

rlib, objdump_bin = sys.argv[1], sys.argv[2]

sym_out = subprocess.check_output([objdump_bin, "-t", rlib], text=True)
reloc_out = subprocess.check_output([objdump_bin, "-r", rlib], text=True)

ALLOWED_PREFIXES = (
    ".iram",
    ".dram",
    ".data",
    ".bss",
    ".noinit",
    ".rtc",
)
ALLOWED_SPECIAL = {"*COM*", "*ABS*"}
FORBIDDEN_SUBSTRINGS = ("panicking", "len_mismatch_fail", "slice_index")


def is_allowed_section(sec: str) -> bool:
    if sec in ALLOWED_SPECIAL:
        return True
    return any(sec.startswith(p) for p in ALLOWED_PREFIXES)


def is_forbidden_section(sec: str) -> bool:
    return sec == ".text" or sec.startswith(".text.") or sec == ".rodata" or sec.startswith(".rodata.")


# Build archive-wide symbol -> defining sections map (ignoring *UND* if defined elsewhere).
defined_sections: dict[str, set[str]] = {}
iram_symbols: set[str] = set()
sym_line_re = re.compile(
    r"^[0-9a-fA-F]+\s+[lgwu!CWIidDfFO\s]{7}\s+(\S+)\s+[0-9a-fA-F]+\s+(?:\S+\s+)?(\S+)$"
)
for line in sym_out.splitlines():
    m = sym_line_re.match(line)
    if not m:
        continue
    sec, name = m.group(1), m.group(2)
    if sec != "*UND*":
        defined_sections.setdefault(name, set()).add(sec)
        if sec == ".iram1.text" or sec.startswith(".iram1.text."):
            iram_symbols.add(name)

if not any("wifi_mac_hard_isr" in s for s in iram_symbols):
    print("ERROR: wifi_mac_hard_isr not found in .iram1.text", file=sys.stderr)
    sys.exit(1)

# Audit every relocation across all .iram1.text and .iram1.text.* sections (including .iram1.text.literal).
cur_sec = ""
violations: list[str] = []
sec_hdr_re = re.compile(r"^RELOCATION RECORDS FOR \[([^\]]+)\]:")
reloc_re = re.compile(r"^[0-9a-fA-F]+\s+(R_XTENSA_\S+)\s+(\S+)")

for line in reloc_out.splitlines():
    hm = sec_hdr_re.match(line)
    if hm:
        cur_sec = hm.group(1)
        continue
    if not (cur_sec == ".iram1.text" or cur_sec.startswith(".iram1.text.")):
        continue
    rm = reloc_re.match(line)
    if not rm:
        continue
    rtype, raw_val = rm.group(1), rm.group(2)
    if rtype == "R_XTENSA_NONE":
        continue
    target = re.sub(r"[+-](?:0x[0-9a-fA-F]+|\d+)$", "", raw_val)

    if any(bad in target for bad in FORBIDDEN_SUBSTRINGS):
        violations.append(f"[{cur_sec}] {rtype} -> {raw_val} (forbidden panic/bounds symbol)")
        continue
    if is_forbidden_section(target):
        violations.append(f"[{cur_sec}] {rtype} -> {raw_val} (forbidden Flash section)")
        continue
    if is_allowed_section(target):
        continue

    secs = defined_sections.get(target)
    if not secs:
        violations.append(f"[{cur_sec}] {rtype} -> {raw_val} (undefined or external non-IRAM symbol)")
        continue
    bad_secs = [s for s in sorted(secs) if is_forbidden_section(s) or not is_allowed_section(s)]
    if bad_secs:
        violations.append(
            f"[{cur_sec}] {rtype} -> {raw_val} (defined in non-IRAM/DRAM section(s): {', '.join(bad_secs)})"
        )

if violations:
    print("ERROR: IRAM sections contain forbidden Flash/non-IRAM relocations:", file=sys.stderr)
    for v in violations:
        print(f"  {v}", file=sys.stderr)
    sys.exit(1)

print("OK: all .iram1.text* relocations resolve exclusively to IRAM/DRAM symbols.")
PYEOF
else
    if [ "$STRICT_BUDGET" -eq 1 ]; then
        echo "ERROR: xtensa-esp32-elf-objdump not found under --strict-budget" >&2
        exit 1
    fi
    echo "WARNING: xtensa-esp32-elf-objdump not found; skipping IRAM relocation audit" >&2
fi
