"""Terminal table formatting, JSON/CSV reporting, and safe local scan logging."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from scanner.scan import PortScanResult

SUPPORTED_OUTPUT_EXTENSIONS = (".json", ".csv")
DEFAULT_LOG_FILE = "scan.log"
CSV_HEADERS = (
    "target",
    "timestamp_utc",
    "port",
    "state",
    "service",
    "banner",
    "risk",
    "risk_reason",
    "error",
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_text(value: str | None) -> str:
    """Strip ASCII control characters to keep terminal and file output safe."""
    if not value:
        return ""
    cleaned = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in value)
    return " ".join(cleaned.split())


def _sanitize_csv_cell(value: object) -> str:
    """Safely format and neutralize potential spreadsheet formula prefixes."""
    if value is None:
        return ""
    text = _sanitize_text(str(value))
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def validate_output_path(output_path: str | Path) -> Path:
    """Validate that an output report path ends in .json or .csv."""
    if isinstance(output_path, Path):
        raw = str(output_path)
    elif isinstance(output_path, str):
        raw = output_path.strip()
    else:
        raise ValueError("Output path must be a non-empty file path (.json or .csv).")

    if not raw:
        raise ValueError("Output path cannot be empty. Provide a .json or .csv file path.")

    path = Path(raw)
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_OUTPUT_EXTENSIONS:
        raise ValueError(
            f"Unsupported output extension '{suffix or '(none)'}' for '{raw}'. "
            "Only .json and .csv output files are supported."
        )
    return path


def validate_log_path(log_path: str | Path) -> Path:
    """Validate that a scan log path is non-empty."""
    if isinstance(log_path, Path):
        raw = str(log_path)
    elif isinstance(log_path, str):
        raw = log_path.strip()
    else:
        raise ValueError("Log file path must be a non-empty string.")

    if not raw:
        raise ValueError("Log file path cannot be empty.")
    return Path(raw)


def _sorted_results(results: Sequence[PortScanResult]) -> list[PortScanResult]:
    """Return scan results sorted deterministically by port number."""
    return sorted(results, key=lambda item: item.port)


def format_terminal_table(target: str, results: Sequence[PortScanResult]) -> str:
    """Format open TCP port results into a clean, safe terminal table."""
    ordered = _sorted_results(results)
    open_results = [item for item in ordered if item.state == "open"]

    lines: list[str] = []
    if not open_results:
        lines.append("  No open TCP ports found.")
        lines.append(f"Scan complete: 0 open / {len(ordered)} scanned.")
        return "\n".join(lines)

    headers = ("PORT", "STATE", "SERVICE", "RISK", "BANNER", "RISK REASON")
    rows: list[tuple[str, str, str, str, str, str]] = []
    for item in open_results:
        banner = _sanitize_text(item.banner) or "-"
        reason = _sanitize_text(item.risk_reason) or "-"
        rows.append((
            f"{item.port}/tcp",
            _sanitize_text(item.state),
            _sanitize_text(item.service),
            _sanitize_text(item.risk),
            banner,
            reason,
        ))

    widths = [
        max(len(headers[idx]), *(len(row[idx]) for row in rows))
        for idx in range(len(headers))
    ]

    header_line = "  ".join(headers[idx].ljust(widths[idx]) for idx in range(len(headers)))
    divider_line = "  ".join("-" * widths[idx] for idx in range(len(headers)))
    lines.append(f"  {header_line}")
    lines.append(f"  {divider_line}")
    for row in rows:
        formatted = "  ".join(row[idx].ljust(widths[idx]) for idx in range(len(headers)))
        lines.append(f"  {formatted}")

    lines.append(f"Scan complete: {len(open_results)} open / {len(ordered)} scanned.")
    return "\n".join(lines)


def build_json_report(
    target: str,
    results: Sequence[PortScanResult],
    timestamp_utc: str | None = None,
) -> dict[str, object]:
    """Build a deterministic JSON-serializable scan report dictionary."""
    ts = timestamp_utc or utc_now_iso()
    ordered = _sorted_results(results)
    open_items = [item for item in ordered if item.state == "open"]

    return {
        "target": _sanitize_text(target),
        "timestamp_utc": ts,
        "ports_scanned": [item.port for item in ordered],
        "ports_scanned_count": len(ordered),
        "open_ports_count": len(open_items),
        "open_ports": [
            {
                "port": item.port,
                "state": item.state,
                "service": _sanitize_text(item.service),
                "banner": _sanitize_text(item.banner),
                "risk": _sanitize_text(item.risk),
                "risk_reason": _sanitize_text(item.risk_reason),
            }
            for item in open_items
        ],
        "results": [
            {
                "port": item.port,
                "state": item.state,
                "error": _sanitize_text(item.error) if item.error else None,
                "service": _sanitize_text(item.service),
                "banner": _sanitize_text(item.banner),
                "risk": _sanitize_text(item.risk),
                "risk_reason": _sanitize_text(item.risk_reason),
            }
            for item in ordered
        ],
    }


def write_json_report(
    output_path: str | Path,
    target: str,
    results: Sequence[PortScanResult],
    timestamp_utc: str | None = None,
) -> Path:
    """Write scan results to a deterministic JSON report file."""
    path = validate_output_path(output_path)
    if path.suffix.lower() != ".json":
        raise ValueError(f"Expected a .json output path, got '{path}'.")

    payload = build_json_report(target, results, timestamp_utc=timestamp_utc)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def write_csv_report(
    output_path: str | Path,
    target: str,
    results: Sequence[PortScanResult],
    timestamp_utc: str | None = None,
) -> Path:
    """Write one safely escaped CSV row per scanned port."""
    path = validate_output_path(output_path)
    if path.suffix.lower() != ".csv":
        raise ValueError(f"Expected a .csv output path, got '{path}'.")

    ts = timestamp_utc or utc_now_iso()
    ordered = _sorted_results(results)
    safe_target = _sanitize_csv_cell(target)

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_HEADERS)
        for item in ordered:
            writer.writerow([
                safe_target,
                ts,
                item.port,
                _sanitize_csv_cell(item.state),
                _sanitize_csv_cell(item.service),
                _sanitize_csv_cell(item.banner),
                _sanitize_csv_cell(item.risk),
                _sanitize_csv_cell(item.risk_reason),
                _sanitize_csv_cell(item.error),
            ])
    return path


def write_report(
    output_path: str | Path,
    target: str,
    results: Sequence[PortScanResult],
    timestamp_utc: str | None = None,
) -> Path:
    """Write either a JSON or CSV report based on the validated file extension."""
    path = validate_output_path(output_path)
    if path.suffix.lower() == ".json":
        return write_json_report(path, target, results, timestamp_utc=timestamp_utc)
    return write_csv_report(path, target, results, timestamp_utc=timestamp_utc)


def log_scan(
    log_path: str | Path,
    target: str,
    results: Sequence[PortScanResult],
    timestamp_utc: str | None = None,
) -> Path:
    """Append a minimal, non-sensitive UTC scan log entry to the local log file."""
    path = validate_log_path(log_path)
    ts = timestamp_utc or utc_now_iso()
    ordered = _sorted_results(results)
    open_count = sum(1 for item in ordered if item.state == "open")
    safe_target = _sanitize_text(target)

    entry = (
        f"{ts} | target={safe_target} | "
        f"ports_scanned={len(ordered)} | open_ports={open_count}\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(entry)
    return path


__all__ = [
    "CSV_HEADERS",
    "DEFAULT_LOG_FILE",
    "SUPPORTED_OUTPUT_EXTENSIONS",
    "build_json_report",
    "format_terminal_table",
    "log_scan",
    "utc_now_iso",
    "validate_log_path",
    "validate_output_path",
    "write_csv_report",
    "write_json_report",
    "write_report",
]
