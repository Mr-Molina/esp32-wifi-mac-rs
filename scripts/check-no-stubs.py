#!/usr/bin/env python3
"""Mechanical anti-stub CI gate for esp32-wifi-mac-rs.

Detects target-cfg `let _ =` discards, ignored stub parameters, constant-0
`read_reg` stubs, unwired public modules, and known 46680ee parity stubs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    id: str
    kind: str
    file: str
    line: int
    detail: str


# Known 46680ee baseline findings, removed task-by-task in Phases 0-6.
BASELINE_IDS: frozenset[str] = frozenset()


_CHAR_LIT_RE = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'")
_RAW_STR_START_RE = re.compile(r'b?r(#*)"')


def strip_rust_comments_and_literals(lines: list[str]) -> list[str]:
    """Replace Rust comments and string/char literals with spaces, preserving line count."""
    sanitized: list[str] = []
    block_comment_depth = 0
    in_string = False
    raw_hashes: int | None = None

    for line in lines:
        out: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            if block_comment_depth > 0:
                if line.startswith("/*", i):
                    block_comment_depth += 1
                    out.extend("  ")
                    i += 2
                elif line.startswith("*/", i):
                    block_comment_depth -= 1
                    out.extend("  ")
                    i += 2
                else:
                    out.append(" ")
                    i += 1
                continue

            if raw_hashes is not None:
                if line[i] == '"' and line[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                    out.extend(" " * (1 + raw_hashes))
                    i += 1 + raw_hashes
                    raw_hashes = None
                else:
                    out.append(" ")
                    i += 1
                continue

            if in_string:
                if line[i] == "\\" and i + 1 < n:
                    out.extend("  ")
                    i += 2
                elif line[i] == '"':
                    out.append(" ")
                    i += 1
                    in_string = False
                else:
                    out.append(" ")
                    i += 1
                continue

            if line.startswith("//", i):
                out.extend(" " * (n - i))
                break
            if line.startswith("/*", i):
                block_comment_depth = 1
                out.extend("  ")
                i += 2
                continue

            m_raw = _RAW_STR_START_RE.match(line, i)
            if m_raw and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                raw_hashes = len(m_raw.group(1))
                span = m_raw.end() - i
                out.extend(" " * span)
                i = m_raw.end()
                continue

            if line[i] == '"' or (
                line.startswith('b"', i)
                and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_"))
            ):
                if line[i] == "b":
                    out.extend("  ")
                    i += 2
                else:
                    out.append(" ")
                    i += 1
                in_string = True
                continue

            m_char = _CHAR_LIT_RE.match(line, i)
            if m_char and (
                line[i] == "'" or i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")
            ):
                span = m_char.end() - i
                out.extend(" " * span)
                i = m_char.end()
                continue

            out.append(line[i])
            i += 1
        sanitized.append("".join(out))
    return sanitized


def _split_cfg_attr_remainder(line: str, pattern: str) -> str | None:
    """If `line` starts with `pattern`, return the remainder after its closing `]`."""
    m = re.match(pattern, line)
    if not m:
        return None
    depth = 0
    for idx in range(m.start(), len(line)):
        ch = line[idx]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return line[idx + 1 :].strip()
    return ""


def strip_test_tail(lines: list[str]) -> list[str]:
    """Mask only `#[cfg(test)]`-annotated items while preserving production code and line numbers."""
    sanitized = strip_rust_comments_and_literals(lines)
    out: list[str] = []
    pending_test_cfg = False
    in_test_block = False
    brace_depth = 0

    for orig_line, clean_line in zip(lines, sanitized):
        stripped = clean_line.strip()
        if in_test_block:
            brace_depth += stripped.count("{") - stripped.count("}")
            out.append("")
            if brace_depth <= 0:
                in_test_block = False
                brace_depth = 0
            continue

        remainder = _split_cfg_attr_remainder(stripped, r"#\[cfg\(test\)\]")
        if remainder is not None:
            pending_test_cfg = True
            stripped = remainder
            if not stripped:
                out.append("")
                continue

        if pending_test_cfg:
            out.append("")
            if not stripped or stripped.startswith("#["):
                continue
            if "{" in stripped:
                depth = stripped.count("{") - stripped.count("}")
                pending_test_cfg = False
                if depth > 0:
                    in_test_block = True
                    brace_depth = depth
            elif stripped.endswith(";"):
                pending_test_cfg = False
            continue

        out.append(orig_line)
    return out


def scan_target_cfg_discards(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rs_file in sorted((root / "crates").rglob("*.rs")):
        rel = rs_file.relative_to(root).as_posix()
        lines = strip_test_tail(rs_file.read_text(encoding="utf-8").splitlines())
        clean_lines = strip_rust_comments_and_literals(lines)
        in_target_cfg = False
        brace_depth = 0
        pending_cfg = False

        for idx, (orig_line, clean_line) in enumerate(zip(lines, clean_lines), start=1):
            stripped = clean_line.strip()
            remainder = _split_cfg_attr_remainder(stripped, r"#\[cfg\(.*target_arch.*\)\]")
            if remainder is not None:
                pending_cfg = True
                stripped = remainder
                if not stripped:
                    continue
            opened_here = False
            if pending_cfg:
                if not stripped or stripped.startswith("#["):
                    continue
                if "{" in stripped:
                    in_target_cfg = True
                    brace_depth = stripped.count("{") - stripped.count("}")
                    pending_cfg = False
                    opened_here = True
                elif stripped.endswith(";"):
                    pending_cfg = False
                    continue
                else:
                    continue

            if in_target_cfg:
                if not opened_here:
                    brace_depth += stripped.count("{") - stripped.count("}")
                scan_text = stripped.split("{", 1)[1].strip() if opened_here else stripped
                m = re.search(
                    r"\blet\s+_\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*|\([^()]+\))\s*;",
                    scan_text,
                )
                if (
                    m
                    and "(" not in m.group(1).lstrip("(")
                    and "black_box" not in m.group(1)
                    and not rel.endswith("printf_shim.rs")
                ):
                    expr = m.group(1).strip()
                    if rel.endswith("phy_bridge.rs") and expr == "bw":
                        fid = "STUB-01"
                    elif rel.endswith("lmac_mmio.rs") and expr == "addr":
                        fid = "STUB-03"
                    elif rel.endswith("lmac_mmio.rs") and expr == "(addr, val)":
                        fid = "STUB-04"
                    else:
                        fid = f"TARGET-DISCARD:{rel}:{idx}"
                    findings.append(
                        Finding(
                            id=fid,
                            kind="target-cfg-discard",
                            file=rel,
                            line=idx,
                            detail=f"Target cfg block discards `{expr}` with `let _ = {expr};`",
                        )
                    )
                if brace_depth <= 0:
                    in_target_cfg = False
                    brace_depth = 0
    return findings


def scan_ignored_stub_params(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    phy_bridge = root / "crates/esp32-wifi-mac/src/phy_bridge.rs"
    if phy_bridge.exists():
        lines = strip_test_tail(phy_bridge.read_text(encoding="utf-8").splitlines())
        for idx, line in enumerate(lines, start=1):
            if "fn new_with_cal_store" in line and re.search(r"\b_store\b", line):
                findings.append(
                    Finding(
                        id="STUB-02",
                        kind="ignored-param-stub",
                        file="crates/esp32-wifi-mac/src/phy_bridge.rs",
                        line=idx,
                        detail="`XtensaPhySession::new_with_cal_store` ignores `_store`",
                    )
                )
            if "pub fn with_dual_core_dport_lock" in line:
                body = "\n".join(lines[idx - 1 : idx + 3])
                if "with_mmio_rmw_lock(f)" in body:
                    findings.append(
                        Finding(
                            id="STUB-08",
                            kind="alias-stub",
                            file="crates/esp32-wifi-mac/src/phy_bridge.rs",
                            line=idx,
                            detail="`with_dual_core_dport_lock` aliases single-core `with_mmio_rmw_lock`",
                        )
                    )
    return findings


def scan_unwired_modules(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    mac_src = root / "crates/esp32-wifi-mac/src"
    other_mac_files = [
        p
        for p in sorted(mac_src.glob("*.rs"))
        if p.name not in {"lib.rs", "coex.rs", "chip_hal.rs"}
    ]
    combined_mac = "\n".join(
        "\n".join(strip_test_tail(p.read_text(encoding="utf-8").splitlines()))
        for p in other_mac_files
    )

    if (mac_src / "coex.rs").exists() and not re.search(
        r"\b(coex::|CoexArbiter|CoexPreference|CoexOwner)\b", combined_mac
    ):
        findings.append(
            Finding(
                id="STUB-05",
                kind="unwired-module",
                file="crates/esp32-wifi-mac/src/coex.rs",
                line=1,
                detail="Public module `coex` has zero callers in `esp32-wifi-mac`",
            )
        )

    if (mac_src / "chip_hal.rs").exists() and not re.search(
        r"\b(chip_hal::|ChipLmacProfile|ChipFamily|Esp32Profile|Esp32S3Profile|Esp32C3Profile|Esp32C6Profile)\b",
        combined_mac,
    ):
        findings.append(
            Finding(
                id="STUB-06",
                kind="unwired-module",
                file="crates/esp32-wifi-mac/src/chip_hal.rs",
                line=1,
                detail="Public module `chip_hal` (`ChipLmacProfile`) has zero callers in `esp32-wifi-mac`",
            )
        )

    sae_rs = root / "crates/esp32-wpa2/src/sae.rs"
    if sae_rs.exists() and not re.search(r"\b(sae::|SaeState|SaeContext)\b", combined_mac):
        findings.append(
            Finding(
                id="STUB-07",
                kind="unwired-module",
                file="crates/esp32-wpa2/src/sae.rs",
                line=1,
                detail="Public module `esp32_wpa2::sae` has zero references in `esp32-wifi-mac`",
            )
        )

    return findings


def scan_known_wiring_stubs(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    sta_fsm = root / "crates/esp32-wifi-mac/src/sta_fsm.rs"
    if sta_fsm.exists():
        lines = strip_test_tail(sta_fsm.read_text(encoding="utf-8").splitlines())
        for idx, line in enumerate(lines, start=1):
            if re.search(r"\buse_hw_ccmp_tx\s*:\s*false\b", line):
                findings.append(
                    Finding(
                        id="STUB-09",
                        kind="disabled-hw-feature",
                        file="crates/esp32-wifi-mac/src/sta_fsm.rs",
                        line=idx,
                        detail="`use_hw_ccmp_tx` defaults to `false`",
                    )
                )
                break

    seam_toml = root / "crates/esp-wifi-sys-esp32-seam/Cargo.toml"
    seam_build = root / "crates/esp-wifi-sys-esp32-seam/build.rs"
    if seam_toml.exists() and seam_build.exists():
        if "libcoexist" in seam_toml.read_text(encoding="utf-8"):
            build_text = seam_build.read_text(encoding="utf-8")
            if "CARGO_FEATURE_LIBCOEXIST" not in build_text and "libcoexist" not in build_text:
                findings.append(
                    Finding(
                        id="STUB-10",
                        kind="dead-cargo-feature",
                        file="crates/esp-wifi-sys-esp32-seam/build.rs",
                        line=36,
                        detail="`libcoexist` Cargo feature is declared in Cargo.toml but ignored in build.rs",
                    )
                )
    return findings


def collect_findings(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(scan_target_cfg_discards(root))
    findings.extend(scan_ignored_stub_params(root))
    findings.extend(scan_unwired_modules(root))
    findings.extend(scan_known_wiring_stubs(root))
    return sorted(findings, key=lambda f: (f.id, f.file, f.line))


def run_self_test(_root: Path) -> int:
    """Verify all stub detectors against a synthetic temporary fixture workspace."""
    expected_ids = {f"STUB-{i:02d}" for i in range(1, 11)}
    with tempfile.TemporaryDirectory(prefix="check-no-stubs-selftest-") as tmp:
        fixture = Path(tmp)
        mac_src = fixture / "crates/esp32-wifi-mac/src"
        wpa_src = fixture / "crates/esp32-wpa2/src"
        seam_dir = fixture / "crates/esp-wifi-sys-esp32-seam"
        mac_src.mkdir(parents=True)
        wpa_src.mkdir(parents=True)
        seam_dir.mkdir(parents=True)

        # Exercises STUB-01 (multi-line target_arch signature), STUB-02, STUB-08,
        # and production code appearing after an inline #[cfg(test)] item.
        (mac_src / "phy_bridge.rs").write_text(
            "#[cfg(test)]\n"
            "use core::marker::PhantomData;\n"
            "\n"
            "#[cfg(target_arch = \"xtensa\")]\n"
            "pub fn set_bw(\n"
            "    bw: u8,\n"
            ") {\n"
            "    let _ = bw;\n"
            "}\n"
            "pub fn new_with_cal_store(_store: ()) {}\n"
            "pub fn with_dual_core_dport_lock<F>(f: F) {\n"
            "    with_mmio_rmw_lock(f)\n"
            "}\n",
            encoding="utf-8",
        )
        # Exercises STUB-03 (single-line brace body) and STUB-04.
        (mac_src / "lmac_mmio.rs").write_text(
            "#[cfg(not(target_arch = \"xtensa\"))]\n"
            "pub fn read_reg(addr: u32) -> u32 { let _ = addr; 0 }\n"
            "#[cfg(not(target_arch = \"xtensa\"))]\n"
            "pub fn write_reg(addr: u32, val: u32) {\n"
            "    let _ = (addr, val);\n"
            "}\n",
            encoding="utf-8",
        )
        # Exercises STUB-05, STUB-06, STUB-07 (unwired modules).
        (mac_src / "coex.rs").write_text("pub struct CoexArbiter;\n", encoding="utf-8")
        (mac_src / "chip_hal.rs").write_text("pub trait ChipLmacProfile {}\n", encoding="utf-8")
        (wpa_src / "sae.rs").write_text("pub struct SaeContext;\n", encoding="utf-8")
        # Exercises STUB-09 and STUB-10.
        (mac_src / "sta_fsm.rs").write_text(
            "pub fn init() { let _ = (use_hw_ccmp_tx: false); }\n",
            encoding="utf-8",
        )
        (seam_dir / "Cargo.toml").write_text(
            "[features]\nlibcoexist = []\n",
            encoding="utf-8",
        )
        (seam_dir / "build.rs").write_text("fn main() {}\n", encoding="utf-8")

        findings = collect_findings(fixture)
        ids = {f.id for f in findings}
        missing_ids = sorted(expected_ids - ids)
        extra_ids = sorted(ids - expected_ids)
        if missing_ids or extra_ids or len(findings) != len(expected_ids):
            print(
                f"SELF-TEST FAIL: expected {sorted(expected_ids)}, got {sorted(ids)} "
                f"(missing={missing_ids}, extra={extra_ids})",
                file=sys.stderr,
            )
            return 1

        print(f"SELF-TEST PASS: detected all {len(findings)} synthetic stub findings:")
        for f in findings:
            print(f"  [{f.id}] {f.file}:{f.line} - {f.detail}")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Anti-stub CI gate for esp32-wifi-mac-rs")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--strict", action="store_true", help="Fail on any stub finding")
    mode.add_argument(
        "--baseline",
        action="store_true",
        help="Allow only the known 46680ee baseline findings; fail on any new stub",
    )
    mode.add_argument("--self-test", action="store_true", help="Verify detection of 46680ee stubs")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent

    if args.self_test:
        return run_self_test(root)

    findings = collect_findings(root)
    unexpected = [f for f in findings if f.id not in BASELINE_IDS]

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            tag = "BASELINE" if f.id in BASELINE_IDS else "NEW"
            print(f"[{tag} {f.id}] {f.file}:{f.line}: {f.detail}")

    if args.strict and findings:
        print(f"ERROR: {len(findings)} stub finding(s) remain in --strict mode.", file=sys.stderr)
        return 1
    if args.baseline and unexpected:
        print(f"ERROR: {len(unexpected)} new stub finding(s) not in baseline.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
