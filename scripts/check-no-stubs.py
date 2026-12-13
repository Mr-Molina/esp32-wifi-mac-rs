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
BASELINE_IDS: frozenset[str] = frozenset(
    {
        "STUB-01",  # phy_bridge.rs:696 set_bandwidth xtensa let _ = bw;
        "STUB-02",  # phy_bridge.rs:441 new_with_cal_store(_store)
        "STUB-03",  # lmac_mmio.rs:380 non-xtensa read_reg -> let _ = addr; 0
        "STUB-04",  # lmac_mmio.rs:399 non-xtensa write_reg -> let _ = (addr, val);
        "STUB-05",  # coex.rs unwired from esp32-wifi-mac
        "STUB-06",  # chip_hal.rs unwired from esp32-wifi-mac
        "STUB-07",  # sae.rs unwired from esp32-wifi-mac
        "STUB-08",  # phy_bridge.rs:247 with_dual_core_dport_lock aliases with_mmio_rmw_lock
        "STUB-09",  # sta_fsm.rs use_hw_ccmp_tx defaults to false
        "STUB-10",  # esp-wifi-sys-esp32-seam/build.rs ignores libcoexist feature
    }
)


def strip_test_tail(lines: list[str]) -> list[str]:
    """Return lines before `#[cfg(test)] mod tests` to avoid flagging unit tests."""
    out: list[str] = []
    for line in lines:
        if re.match(r"^\s*#\[cfg\(test\)\]", line):
            break
        out.append(line)
    return out


def scan_target_cfg_discards(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for rs_file in sorted((root / "crates").rglob("*.rs")):
        rel = rs_file.relative_to(root).as_posix()
        lines = strip_test_tail(rs_file.read_text(encoding="utf-8").splitlines())
        in_target_cfg = False
        brace_depth = 0
        pending_cfg = False

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if re.match(r"^#\[cfg\(.*target_arch.*\)\]", stripped):
                pending_cfg = True
                continue
            if pending_cfg:
                if "{" in stripped:
                    in_target_cfg = True
                    brace_depth = stripped.count("{") - stripped.count("}")
                    pending_cfg = False
                elif stripped and not stripped.startswith("#["):
                    pending_cfg = False
                continue

            if in_target_cfg:
                brace_depth += stripped.count("{") - stripped.count("}")
                m = re.match(r"^let\s+_\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*|\([^()]+\))\s*;", stripped)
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
            if "fn new_with_cal_store" in line and "_store" in line:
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


def run_self_test(root: Path) -> int:
    findings = collect_findings(root)
    ids = {f.id for f in findings}
    files = {f.file for f in findings}
    required_files = {
        "crates/esp32-wifi-mac/src/phy_bridge.rs",
        "crates/esp32-wifi-mac/src/coex.rs",
        "crates/esp32-wifi-mac/src/chip_hal.rs",
        "crates/esp32-wpa2/src/sae.rs",
    }
    missing_ids = sorted(BASELINE_IDS - ids)
    missing_files = sorted(required_files - files)
    if missing_ids or missing_files or len(findings) != 10:
        print(
            f"SELF-TEST FAIL: expected 10 findings ({sorted(BASELINE_IDS)}), "
            f"got {len(findings)} ({sorted(ids)}); missing_ids={missing_ids}, missing_files={missing_files}",
            file=sys.stderr,
        )
        return 1

    print(f"SELF-TEST PASS: detected all {len(findings)} known 46680ee stub findings:")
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
