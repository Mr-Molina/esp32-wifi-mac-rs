#!/usr/bin/env python3
"""Extract hardware MMIO register addresses from Xtensa/RISC-V static archives.

Disassembles `.a` archives with `xtensa-esp32-elf-objdump` (or RISC-V objdump),
resolves `l32r` literal pools, `l32i`/`s32i` byte offsets, shifted base literals
(e.g. `(0x07fee7a4 - slot) << 3` -> `0x3FF7_3D20`), and RISC-V `lui`+`addi`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

MMIO_MIN = 0x3FF0_0000
MMIO_MAX = 0x600F_FFFF


def is_mmio(addr: int) -> bool:
    return MMIO_MIN <= addr <= MMIO_MAX


def find_objdump(archive: Path) -> str:
    name = archive.as_posix().lower()
    if any(chip in name for chip in ("esp32c2", "esp32c3", "esp32c6")):
        candidates = ["riscv32-esp-elf-objdump", "llvm-objdump-19", "llvm-objdump"]
    elif "esp32s2" in name:
        candidates = ["xtensa-esp32s2-elf-objdump", "xtensa-esp32-elf-objdump"]
    elif "esp32s3" in name:
        candidates = ["xtensa-esp32s3-elf-objdump", "xtensa-esp32-elf-objdump"]
    else:
        candidates = ["xtensa-esp32-elf-objdump", "riscv32-esp-elf-objdump", "llvm-objdump-19"]

    for cand in candidates:
        found = shutil.which(cand)
        if found:
            return found

    export_sh = Path.home() / "export-esp.sh"
    if export_sh.exists():
        for cand in candidates:
            cmd = f"source '{export_sh}' >/dev/null 2>&1 && command -v {cand}"
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()

    raise FileNotFoundError(f"Could not find {candidates[0]} on PATH or via ~/export-esp.sh")


def disassemble(objdump: str, archive: Path) -> str:
    env = os.environ.copy()
    objdump_dir = str(Path(objdump).parent)
    env["PATH"] = f"{objdump_dir}:{env.get('PATH', '')}"
    return subprocess.check_output([objdump, "-d", str(archive)], text=True, env=env)


def extract_from_disassembly(disasm: str, symbol_filter: str | None = None) -> dict[str, list[dict[str, str]]]:
    """Return {symbol: [{address, source, instruction}, ...]} for MMIO accesses."""
    results: dict[str, list[dict[str, str]]] = {}
    cur_sym: str | None = None
    reg_vals: dict[str, int] = {}
    lui_vals: dict[str, int] = {}

    sym_re = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:$")
    l32r_re = re.compile(r"\bl32r\s+(a\d+),\s+\S+\s+<[^>]+>\s+\(([0-9a-fA-F]+)\b")
    slli_re = re.compile(r"\bslli\s+(a\d+),\s+(a\d+),\s+(\d+)\b")
    mem_re = re.compile(r"\b(?:l32i|s32i|l16ui|l8ui|s8i|s16i)(?:\.n)?\s+\S+,\s+(a\d+),\s+(0x[0-9a-fA-F]+|\d+)\b")
    lui_re = re.compile(r"\blui\s+(\w+),\s+(0x[0-9a-fA-F]+|\d+)\b")
    rv_addi_re = re.compile(r"\baddi\s+(\w+),\s+(\w+),\s+(-?(?:0x[0-9a-fA-F]+|\d+))\b")
    rv_off_re = re.compile(r"\b(?:lw|sw|lh|sh|lb|sb|lhu|lbu)\s+\w+,\s+(-?(?:0x[0-9a-fA-F]+|\d+))\((\w+)\)")

    def record(sym: str, addr: int, source: str, insn: str) -> None:
        if not is_mmio(addr):
            return
        if symbol_filter and sym != symbol_filter:
            return
        entry = {"address": f"0x{addr:08X}", "source": source, "instruction": insn.strip()}
        bucket = results.setdefault(sym, [])
        if entry not in bucket:
            bucket.append(entry)

    for line in disasm.splitlines():
        m_sym = sym_re.match(line)
        if m_sym:
            name = m_sym.group(1)
            if "-" not in name and "+" not in name:
                cur_sym = name
                reg_vals.clear()
                lui_vals.clear()
            else:
                cur_sym = None
            continue

        if cur_sym is None:
            continue
        if symbol_filter and cur_sym != symbol_filter:
            continue

        m_l32r = l32r_re.search(line)
        if m_l32r:
            reg, hex_val = m_l32r.group(1), m_l32r.group(2)
            val = int(hex_val, 16)
            reg_vals[reg] = val
            if is_mmio(val):
                record(cur_sym, val, "l32r", line)
            continue

        m_slli = slli_re.search(line)
        if m_slli:
            dst, src, shift = m_slli.group(1), m_slli.group(2), int(m_slli.group(3))
            if src in reg_vals:
                shifted = (reg_vals[src] << shift) & 0xFFFF_FFFF
                reg_vals[dst] = shifted
                if is_mmio(shifted):
                    record(cur_sym, shifted, f"l32r+slli({shift})", line)
            continue

        m_mem = mem_re.search(line)
        if m_mem:
            base_reg, off_str = m_mem.group(1), m_mem.group(2)
            off = int(off_str, 16) if off_str.startswith("0x") else int(off_str)
            if base_reg in reg_vals and is_mmio(reg_vals[base_reg]):
                record(cur_sym, reg_vals[base_reg] + off, f"l32r+offset(0x{off:x})", line)
            continue

        m_lui = lui_re.search(line)
        if m_lui:
            reg, imm_s = m_lui.group(1), m_lui.group(2)
            imm = int(imm_s, 16) if imm_s.startswith("0x") else int(imm_s)
            lui_vals[reg] = (imm << 12) & 0xFFFF_FFFF
            continue

        m_addi = rv_addi_re.search(line)
        if m_addi:
            dst, src, imm_s = m_addi.group(1), m_addi.group(2), m_addi.group(3)
            imm = int(imm_s, 0)
            if src in lui_vals:
                addr = (lui_vals[src] + imm) & 0xFFFF_FFFF
                lui_vals[dst] = addr
                if is_mmio(addr):
                    record(cur_sym, addr, "lui+addi", line)
            continue

        m_rv = rv_off_re.search(line)
        if m_rv:
            off_s, base_reg = m_rv.group(1), m_rv.group(2)
            off = int(off_s, 0)
            if base_reg in lui_vals:
                addr = (lui_vals[base_reg] + off) & 0xFFFF_FFFF
                if is_mmio(addr):
                    record(cur_sym, addr, "lui+offset", line)

    return results


def run_self_test(root: Path) -> int:
    libpp = root / ".cache/esp-wifi-sys-esp32-0.3.0/libs/libpp.a"
    if not libpp.exists():
        print(f"SELF-TEST FAIL: missing {libpp} (run scripts/fetch-upstream.sh first)", file=sys.stderr)
        return 1

    objdump = find_objdump(libpp)
    disasm = disassemble(objdump, libpp)
    extracted = extract_from_disassembly(disasm, symbol_filter="hal_mac_txq_enable")
    addrs = {entry["address"] for entry in extracted.get("hal_mac_txq_enable", [])}
    if "0x3FF73D20" not in addrs:
        print(
            f"SELF-TEST FAIL: expected 0x3FF73D20 (TX_PLCP0_TRIG_REG) in hal_mac_txq_enable, got {sorted(addrs)}",
            file=sys.stderr,
        )
        return 1

    print("SELF-TEST PASS: extracted 0x3FF73D20 (TX_PLCP0_TRIG_REG) from libpp.a::hal_mac_txq_enable")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract MMIO register addresses from Espressif .a archives")
    parser.add_argument("--archive", type=Path, help="Path to static .a archive")
    parser.add_argument("--symbol", type=str, default=None, help="Optional symbol name filter")
    parser.add_argument("--out", type=Path, default=None, help="Output JSON path (stdout if omitted)")
    parser.add_argument("--self-test", action="store_true", help="Verify 0x3FF7_3D20 extraction from libpp.a")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent

    if args.self_test:
        return run_self_test(root)

    if not args.archive:
        parser.error("--archive is required unless --self-test is specified")

    objdump = find_objdump(args.archive)
    disasm = disassemble(objdump, args.archive)
    extracted = extract_from_disassembly(disasm, symbol_filter=args.symbol)
    payload = json.dumps(
        {
            "archive": str(args.archive),
            "symbol": args.symbol,
            "registers": extracted,
        },
        indent=2,
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
