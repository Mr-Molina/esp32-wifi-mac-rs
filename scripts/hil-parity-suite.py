#!/usr/bin/env python3
"""Automated ESP32 silicon HIL parity benchmark & interoperability suite (Task 7.2).

Implements the 8 physical silicon HIL verification checks from Task 7.2:
  1. iperf3_throughput       - HT20 downlink (>=20 Mbps), uplink (>=18 Mbps), HT40 (>=35 Mbps)
  2. stall_nvs_soak          - 10-min audio/HTTP soak + 100ms stalls + NVS erases (0 drops/crashes)
  3. boot_timing             - Cold boot w/ NVS RF cal <= 0.8 s, fast reconnect <= 0.3 s
  4. silent_ap_cut           - Silent AP power-cut detection <= 3.0 s & automatic recovery
  5. live_router_interop     - Open, WPA2-PSK, WPA3-SAE H2E (MFPR=1), Transition, OWE, 802.1X
  6. softap_sleep_wake_ap_sta- iOS/Android SoftAP 5-min sleep/wake (0% loss) + STA HTTP (AP+STA)
  7. modem_sleep_current     - PowerSaveMode::Minimum avg current <= 30 mA w/ TCP keepalive
  8. wifi_bt_coex            - Simultaneous Wi-Fi HTTP + BTDM A2DP audio (0 dropouts, Balance)

Supports `--dry-run` and `--self-test` modes for host-side syntax and logic
verification without live hardware. Live mode never fabricates telemetry.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class ThresholdSpec:
    metric: str
    op: str  # ">=", "<=", "=="
    target: float
    unit: str

    def evaluate(self, observed: float) -> bool:
        if self.op == ">=":
            return observed >= self.target
        if self.op == "<=":
            return observed <= self.target
        if self.op == "==":
            return observed == self.target
        raise ValueError(f"Unsupported threshold operator: {self.op}")


@dataclass(frozen=True)
class HilCheckSpec:
    id: str
    index: int
    title: str
    description: str
    thresholds: tuple[ThresholdSpec, ...]
    required_tools: tuple[str, ...]
    duration_estimate_s: int


@dataclass
class HilCheckResult:
    id: str
    index: int
    title: str
    status: str  # "PASS", "FAIL", "DRY_RUN", "SKIPPED"
    metrics: dict[str, float] = field(default_factory=dict)
    details: str = ""
    elapsed_s: float = 0.0


HIL_CHECKS: tuple[HilCheckSpec, ...] = (
    HilCheckSpec(
        id="iperf3_throughput",
        index=1,
        title="HT20/HT40 iperf3 TCP Throughput",
        description=(
            "Measure HT20 TCP downlink (>= 20 Mbps) & uplink (>= 18 Mbps), "
            "plus HT40 TCP throughput (>= 35 Mbps) against reference AP."
        ),
        thresholds=(
            ThresholdSpec("ht20_downlink_mbps", ">=", 20.0, "Mbps"),
            ThresholdSpec("ht20_uplink_mbps", ">=", 18.0, "Mbps"),
            ThresholdSpec("ht40_throughput_mbps", ">=", 35.0, "Mbps"),
        ),
        required_tools=("iperf3",),
        duration_estimate_s=90,
    ),
    HilCheckSpec(
        id="stall_nvs_soak",
        index=2,
        title="10-Min Audio/HTTP Soak + 100ms Stalls + NVS Erases",
        description=(
            "Run 10-minute (600 s) audio/HTTP soak with injected 100 ms loop stalls "
            "and NVS Flash sector erases; require 0 RX drops and 0 crashes."
        ),
        thresholds=(
            ThresholdSpec("soak_duration_s", ">=", 600.0, "s"),
            ThresholdSpec("rx_drops", "==", 0.0, "frames"),
            ThresholdSpec("crashes", "==", 0.0, "events"),
        ),
        required_tools=(),
        duration_estimate_s=600,
    ),
    HilCheckSpec(
        id="boot_timing",
        index=3,
        title="Cold Boot & Fast Reconnect Timing",
        description=(
            "Measure cold boot with NVS cached RF calibration to IP-ready (<= 0.8 s) "
            "and warm fast reconnect (<= 0.3 s)."
        ),
        thresholds=(
            ThresholdSpec("cold_boot_ip_ready_s", "<=", 0.8, "s"),
            ThresholdSpec("fast_reconnect_s", "<=", 0.3, "s"),
        ),
        required_tools=(),
        duration_estimate_s=20,
    ),
    HilCheckSpec(
        id="silent_ap_cut",
        index=4,
        title="Silent AP Power-Cut Disconnect & Recovery",
        description=(
            "Cut reference AP power silently without Deauth; verify disconnect "
            "detection <= 3.0 s and automatic link recovery when AP returns."
        ),
        thresholds=(
            ThresholdSpec("disconnect_detect_s", "<=", 3.0, "s"),
            ThresholdSpec("auto_recovered", "==", 1.0, "bool"),
        ),
        required_tools=(),
        duration_estimate_s=45,
    ),
    HilCheckSpec(
        id="live_router_interop",
        index=5,
        title="Live Router & FreeRADIUS Interop Matrix",
        description=(
            "Verify STA association and traffic across Open captive portal, WPA2-PSK, "
            "WPA3-SAE H2E (MFPR=1), WPA2/3 Transition, OWE, and FreeRADIUS 802.1X EAP-TLS/PEAP."
        ),
        thresholds=(
            ThresholdSpec("open_ok", "==", 1.0, "bool"),
            ThresholdSpec("wpa2_psk_ok", "==", 1.0, "bool"),
            ThresholdSpec("wpa3_sae_h2e_ok", "==", 1.0, "bool"),
            ThresholdSpec("wpa2_wpa3_transition_ok", "==", 1.0, "bool"),
            ThresholdSpec("owe_ok", "==", 1.0, "bool"),
            ThresholdSpec("eap_tls_peap_ok", "==", 1.0, "bool"),
        ),
        required_tools=(),
        duration_estimate_s=180,
    ),
    HilCheckSpec(
        id="softap_sleep_wake_ap_sta",
        index=6,
        title="Smartphone SoftAP Sleep/Wake + Concurrent STA HTTP (AP+STA)",
        description=(
            "Associate iOS and Android clients to WPA2/WPA3 SoftAP across 5-minute "
            "(300 s) sleep/wake pings (0% packet loss) while STA streams HTTP."
        ),
        thresholds=(
            ThresholdSpec("softap_ping_loss_pct", "==", 0.0, "%"),
            ThresholdSpec("sta_http_errors", "==", 0.0, "errors"),
        ),
        required_tools=("ping",),
        duration_estimate_s=310,
    ),
    HilCheckSpec(
        id="modem_sleep_current",
        index=7,
        title="Modem Sleep PowerSaveMode::Minimum Current",
        description=(
            "Measure PowerSaveMode::Minimum average current (<= 30.0 mA) with "
            "active TCP socket keepalive."
        ),
        thresholds=(
            ThresholdSpec("avg_current_ma", "<=", 30.0, "mA"),
            ThresholdSpec("tcp_keepalive_ok", "==", 1.0, "bool"),
        ),
        required_tools=(),
        duration_estimate_s=60,
    ),
    HilCheckSpec(
        id="wifi_bt_coex",
        index=8,
        title="Wi-Fi HTTP + BTDM A2DP Audio Coexistence",
        description=(
            "Stream simultaneous Wi-Fi HTTP traffic and BTDM A2DP audio under "
            "CoexPreference::Balance with 0 audio dropouts."
        ),
        thresholds=(
            ThresholdSpec("audio_dropouts", "==", 0.0, "events"),
            ThresholdSpec("wifi_http_ok", "==", 1.0, "bool"),
        ),
        required_tools=(),
        duration_estimate_s=90,
    ),
)

CHECK_BY_ID: dict[str, HilCheckSpec] = {c.id: c for c in HIL_CHECKS}


def discover_serial_ports() -> list[str]:
    """Return sorted candidate ESP32 serial ports present on this host."""
    patterns = ("/dev/ttyUSB*", "/dev/ttyACM*")
    found: list[str] = []
    for pattern in patterns:
        found.extend(sorted(glob.glob(pattern)))
    return found


def evaluate_thresholds(spec: HilCheckSpec, metrics: dict[str, float]) -> tuple[bool, list[str]]:
    """Evaluate observed metrics against a check's ThresholdSpec list."""
    failures: list[str] = []
    for t in spec.thresholds:
        if t.metric not in metrics:
            failures.append(f"missing metric '{t.metric}'")
            continue
        val = metrics[t.metric]
        if not t.evaluate(val):
            failures.append(f"{t.metric}={val} (expected {t.op} {t.target} {t.unit})")
    return (len(failures) == 0, failures)


def select_checks(raw_checks: str) -> list[HilCheckSpec]:
    """Parse --checks selector ('all' or comma-separated IDs/indices)."""
    if raw_checks.strip().lower() == "all":
        return list(HIL_CHECKS)
    selected: list[HilCheckSpec] = []
    seen: set[str] = set()
    by_index = {str(c.index): c for c in HIL_CHECKS}
    for token in raw_checks.split(","):
        key = token.strip()
        if not key:
            continue
        spec = CHECK_BY_ID.get(key) or by_index.get(key)
        if spec is None:
            valid = ", ".join(c.id for c in HIL_CHECKS)
            raise ValueError(f"Unknown check '{key}'. Valid IDs: {valid}")
        if spec.id not in seen:
            selected.append(spec)
            seen.add(spec.id)
    if not selected:
        raise ValueError("No checks selected.")
    return selected


def send_serial_command(port: str, baud: int, cmd: str, timeout_s: float = 10.0) -> str:
    """Send a line command over serial and collect JSON/text response lines.

    Requires `pyserial` (`pip install pyserial`) on live HIL hosts.
    """
    try:
        import serial  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "pyserial is required for live serial HIL execution (pip install pyserial)"
        ) from exc

    with serial.Serial(port, baudrate=baud, timeout=1.0) as ser:
        ser.reset_input_buffer()
        ser.write((cmd.strip() + "\n").encode("utf-8"))
        ser.flush()
        deadline = time.monotonic() + timeout_s
        lines: list[str] = []
        while time.monotonic() < deadline:
            raw = ser.readline()
            if not raw:
                continue
            line = raw.decode("utf-8", errors="replace").strip()
            lines.append(line)
            if line.startswith("HIL_DONE "):
                break
        return "\n".join(lines)


def parse_hil_metrics(output: str) -> dict[str, float]:
    """Parse `HIL_DONE {...}` JSON payload from target serial output."""
    for line in reversed(output.splitlines()):
        if line.startswith("HIL_DONE "):
            payload = line[len("HIL_DONE ") :].strip()
            data = json.loads(payload)
            return {k: float(v) for k, v in data.items()}
    raise RuntimeError("Target did not emit a 'HIL_DONE <json>' telemetry line.")


def run_live_check(
    spec: HilCheckSpec,
    port: str,
    baud: int,
    iperf_host: str | None,
) -> HilCheckResult:
    """Execute one HIL check against live ESP32 hardware over serial."""
    t0 = time.monotonic()
    missing_tools = [tool for tool in spec.required_tools if shutil.which(tool) is None]
    if missing_tools:
        return HilCheckResult(
            id=spec.id,
            index=spec.index,
            title=spec.title,
            status="FAIL",
            details=f"Missing required host tool(s): {', '.join(missing_tools)}",
            elapsed_s=round(time.monotonic() - t0, 3),
        )

    iperf_proc: subprocess.Popen[str] | None = None
    try:
        if spec.id == "iperf3_throughput" and iperf_host is None:
            iperf_proc = subprocess.Popen(
                ["iperf3", "-s", "-1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )

        cmd = f"HIL_RUN {spec.id}"
        if spec.id == "iperf3_throughput" and iperf_host:
            cmd += f" host={iperf_host}"

        raw_out = send_serial_command(
            port,
            baud,
            cmd,
            timeout_s=float(spec.duration_estimate_s + 30),
        )
        metrics = parse_hil_metrics(raw_out)
        ok, failures = evaluate_thresholds(spec, metrics)
        return HilCheckResult(
            id=spec.id,
            index=spec.index,
            title=spec.title,
            status="PASS" if ok else "FAIL",
            metrics=metrics,
            details="All thresholds satisfied." if ok else "; ".join(failures),
            elapsed_s=round(time.monotonic() - t0, 3),
        )
    except Exception as exc:
        return HilCheckResult(
            id=spec.id,
            index=spec.index,
            title=spec.title,
            status="FAIL",
            details=str(exc),
            elapsed_s=round(time.monotonic() - t0, 3),
        )
    finally:
        if iperf_proc is not None and iperf_proc.poll() is None:
            iperf_proc.terminate()
            try:
                iperf_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                iperf_proc.kill()
                iperf_proc.wait()


def run_dry_run(checks: list[HilCheckSpec], port: str | None, baud: int) -> list[HilCheckResult]:
    """Build a dry-run plan for all selected checks without touching hardware."""
    results: list[HilCheckResult] = []
    port_note = port if port else "none detected"
    for spec in checks:
        req = ", ".join(f"{t.metric} {t.op} {t.target} {t.unit}" for t in spec.thresholds)
        results.append(
            HilCheckResult(
                id=spec.id,
                index=spec.index,
                title=spec.title,
                status="DRY_RUN",
                details=f"port={port_note} baud={baud} | thresholds: {req}",
                elapsed_s=0.0,
            )
        )
    return results


def render_markdown_scorecard(results: list[HilCheckResult], port: str | None) -> str:
    """Format HIL results as a Markdown scorecard table."""
    lines = [
        "# ESP32 Physical Silicon HIL Parity Scorecard (Task 7.2)",
        "",
        f"- Serial port: `{port or 'none'}`",
        f"- Total checks: `{len(results)}`",
        "",
        "| # | Check | Status | Details |",
        "|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r.index} | `{r.id}` ({r.title}) | {r.status} | {r.details} |")
    lines.append("")
    return "\n".join(lines)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"Self-test assertion failed: {message}")


def run_self_test() -> int:
    """Verify check definitions, threshold evaluation, parsing, and dry-run logic."""
    _require(len(HIL_CHECKS) == 8, f"Expected 8 HIL checks, found {len(HIL_CHECKS)}")
    _require([c.index for c in HIL_CHECKS] == list(range(1, 9)), "Indices must be 1..8")

    # 1. Threshold pass/fail verification across all 8 checks
    passing_samples: dict[str, dict[str, float]] = {
        "iperf3_throughput": {
            "ht20_downlink_mbps": 22.5,
            "ht20_uplink_mbps": 19.2,
            "ht40_throughput_mbps": 37.8,
        },
        "stall_nvs_soak": {"soak_duration_s": 600.0, "rx_drops": 0.0, "crashes": 0.0},
        "boot_timing": {"cold_boot_ip_ready_s": 0.72, "fast_reconnect_s": 0.24},
        "silent_ap_cut": {"disconnect_detect_s": 2.4, "auto_recovered": 1.0},
        "live_router_interop": {
            "open_ok": 1.0,
            "wpa2_psk_ok": 1.0,
            "wpa3_sae_h2e_ok": 1.0,
            "wpa2_wpa3_transition_ok": 1.0,
            "owe_ok": 1.0,
            "eap_tls_peap_ok": 1.0,
        },
        "softap_sleep_wake_ap_sta": {"softap_ping_loss_pct": 0.0, "sta_http_errors": 0.0},
        "modem_sleep_current": {"avg_current_ma": 24.8, "tcp_keepalive_ok": 1.0},
        "wifi_bt_coex": {"audio_dropouts": 0.0, "wifi_http_ok": 1.0},
    }
    for spec in HIL_CHECKS:
        ok, failures = evaluate_thresholds(spec, passing_samples[spec.id])
        _require(ok, f"Expected pass for {spec.id}, got {failures}")

    # 2. Failure detection verification
    ok_bad_tp, failures_tp = evaluate_thresholds(
        CHECK_BY_ID["iperf3_throughput"],
        {"ht20_downlink_mbps": 15.0, "ht20_uplink_mbps": 18.0, "ht40_throughput_mbps": 35.0},
    )
    _require(not ok_bad_tp and len(failures_tp) == 1, "Expected 1 throughput failure")

    ok_bad_cur, failures_cur = evaluate_thresholds(
        CHECK_BY_ID["modem_sleep_current"],
        {"avg_current_ma": 35.2, "tcp_keepalive_ok": 1.0},
    )
    _require(not ok_bad_cur and len(failures_cur) == 1, "Expected 1 current failure")

    # 3. Serial telemetry parser verification
    parsed = parse_hil_metrics("boot log...\nHIL_DONE {\"avg_current_ma\": 25.5, \"tcp_keepalive_ok\": 1}\n")
    _require(
        parsed["avg_current_ma"] == 25.5 and parsed["tcp_keepalive_ok"] == 1.0,
        "Parsed metrics mismatch",
    )

    # 4. Selector + dry-run + Markdown rendering verification
    subset = select_checks("1,modem_sleep_current")
    _require(
        [c.id for c in subset] == ["iperf3_throughput", "modem_sleep_current"],
        "Check selector mismatch",
    )
    dry = run_dry_run(list(HIL_CHECKS), port=None, baud=115200)
    _require(len(dry) == 8 and all(r.status == "DRY_RUN" for r in dry), "Dry-run mismatch")
    md = render_markdown_scorecard(dry, port=None)
    _require("| 8 | `wifi_bt_coex`" in md, "Markdown scorecard missing check 8")

    # 5. Serial port discovery returns a list without raising
    ports = discover_serial_ports()
    _require(isinstance(ports, list), "discover_serial_ports must return a list")

    print("hil-parity-suite self-test: PASS (8 checks, thresholds, parser, dry-run verified)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ESP32 physical silicon HIL parity benchmark & interop suite (Task 7.2)"
    )
    parser.add_argument("--port", default=None, help="Serial port (default: auto-detect /dev/ttyUSB*|/dev/ttyACM*)")
    parser.add_argument("--baud", type=int, default=115200, help="Serial baud rate (default: 115200)")
    parser.add_argument("--checks", default="all", help="Comma-separated check IDs/numbers or 'all'")
    parser.add_argument("--iperf-host", default=None, help="External iperf3 server IP (default: spawn local server)")
    parser.add_argument("--dry-run", action="store_true", help="Print planned checks and thresholds without hardware")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-tests without hardware")
    parser.add_argument("--list", action="store_true", help="List all 8 HIL checks and exit")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON results")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Optional path to write Markdown scorecard")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.list:
        for c in HIL_CHECKS:
            print(f"{c.index}. {c.id}: {c.title}")
        return 0

    if args.baud <= 0:
        print(f"Error: --baud must be a positive integer (got {args.baud}).", file=sys.stderr)
        return 2

    try:
        selected = select_checks(args.checks)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    ports = discover_serial_ports()
    port = args.port or (ports[0] if ports else None)

    if args.dry_run:
        results = run_dry_run(selected, port=port, baud=args.baud)
        print(render_markdown_scorecard(results, port=port))
    else:
        if port is None:
            print(
                "Error: No ESP32 serial port detected (/dev/ttyUSB*, /dev/ttyACM*). "
                "Attach hardware or pass --dry-run / --self-test.",
                file=sys.stderr,
            )
            return 1
        if not os.path.exists(port):
            print(f"Error: Serial port '{port}' does not exist.", file=sys.stderr)
            return 1

        results = [
            run_live_check(spec, port=port, baud=args.baud, iperf_host=args.iperf_host)
            for spec in selected
        ]
        print(render_markdown_scorecard(results, port=port))

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps([asdict(r) for r in results], indent=2) + "\n",
            encoding="utf-8",
        )
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(
            render_markdown_scorecard(results, port=port),
            encoding="utf-8",
        )

    if not args.dry_run and any(r.status != "PASS" for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
