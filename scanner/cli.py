"""Command-line interface and input validation for the safe network scanner."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress
import math
import re
import sys
from typing import Sequence

MIN_PORT = 1
MAX_PORT = 65535
MAX_THREADS = 100
DEFAULT_TIMEOUT = 1.0
DEFAULT_THREADS = 20
DEFAULT_RATE_LIMIT = 0.0

_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_PRIVATE_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".intranet",
    ".localdomain",
    ".home.arpa",
)


@dataclass(frozen=True)
class ScanConfig:
    """Validated configuration for a network scan."""

    target: str
    ports: list[int]
    timeout: float
    threads: int
    rate_limit: float
    i_have_permission: bool
    output_path: str | None = None
    log_file: str = "scan.log"


def parse_ports(port_spec: str) -> list[int]:
    """Parse a port string (single, range, or comma-separated) into sorted unique ints."""
    if not isinstance(port_spec, str) or not port_spec.strip():
        raise ValueError(
            "Port specification cannot be empty. Provide ports between 1 and 65535 "
            "(for example: 80, 20-25, or 22,80,443)."
        )

    ports: set[int] = set()
    for raw_part in port_spec.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError(
                f"Malformed port list '{port_spec}': empty entry found. "
                "Use formats like 80, 20-25, or 22,80,443."
            )

        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].strip() or not bounds[1].strip():
                raise ValueError(
                    f"Malformed port range '{part}'. Expected start-end (e.g., 20-25)."
                )
            start_str, end_str = bounds[0].strip(), bounds[1].strip()
            if not (start_str.isascii() and start_str.isdigit() and end_str.isascii() and end_str.isdigit()):
                raise ValueError(
                    f"Malformed port range '{part}'. Port bounds must be integers between "
                    f"{MIN_PORT} and {MAX_PORT}."
                )
            start = int(start_str)
            end = int(end_str)
            if start < MIN_PORT or end > MAX_PORT:
                raise ValueError(
                    f"Port range '{part}' is out of bounds. Ports must be between "
                    f"{MIN_PORT} and {MAX_PORT}."
                )
            if start > end:
                raise ValueError(
                    f"Invalid port range '{part}': start port ({start}) cannot exceed "
                    f"end port ({end})."
                )
            ports.update(range(start, end + 1))
        else:
            if not (part.isascii() and part.isdigit()):
                raise ValueError(
                    f"Invalid port '{part}'. Ports must be integers between "
                    f"{MIN_PORT} and {MAX_PORT}."
                )
            port = int(part)
            if port < MIN_PORT or port > MAX_PORT:
                raise ValueError(
                    f"Port {port} is out of bounds. Ports must be between "
                    f"{MIN_PORT} and {MAX_PORT}."
                )
            ports.add(port)

    return sorted(ports)


def _is_private_hostname(hostname: str) -> bool:
    """Return True for localhost, private domain suffixes, and unqualified local names."""
    lower = hostname.lower()
    if lower == "localhost" or lower.endswith(_PRIVATE_HOST_SUFFIXES):
        return True
    # Single-label hostnames (without a dot) refer to local/intranet hosts.
    return "." not in lower


def validate_target(target: str, i_have_permission: bool = False) -> str:
    """Validate a single scan target and enforce permission checks for public targets."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError(
            "Target cannot be empty. Provide a localhost, private IP, or authorized host."
        )

    cleaned = target.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(
            f"Invalid target '{cleaned}': target must not contain whitespace."
        )

    if cleaned.startswith("-"):
        raise ValueError(
            f"Invalid target '{cleaned}': target must not begin with '-'."
        )

    if "/" in cleaned:
        raise ValueError(
            f"Invalid target '{cleaned}': CIDR ranges are not allowed. "
            "Provide a single IP address or hostname."
        )

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        ip = None

    if ip is not None:
        if ip.is_unspecified or ip.is_multicast:
            raise ValueError(
                f"Invalid target '{cleaned}': unspecified or multicast addresses cannot be scanned."
            )
        is_local_or_private = ip.is_loopback or ip.is_private or ip.is_link_local
        if not is_local_or_private and not i_have_permission:
            raise ValueError(
                f"Permission required: '{cleaned}' is a public IP address. "
                "Re-run with --i-have-permission only if you own or have written "
                "authorization to scan this target."
            )
        return cleaned

    if ":" in cleaned:
        raise ValueError(f"Invalid target '{cleaned}': malformed IPv6 address.")

    if re.fullmatch(r"[\d.]+", cleaned):
        raise ValueError(f"Invalid target '{cleaned}': malformed IPv4 address.")

    if len(cleaned) > 253 or cleaned.startswith(".") or cleaned.endswith("."):
        raise ValueError(f"Invalid hostname '{cleaned}'.")

    labels = cleaned.split(".")
    if any(not _HOSTNAME_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(
            f"Invalid hostname '{cleaned}'. Hostname labels must contain only "
            "alphanumeric characters and internal hyphens."
        )

    if labels[-1].isdigit():
        raise ValueError(
            f"Invalid target '{cleaned}': malformed IP address or invalid hostname."
        )

    if not _is_private_hostname(cleaned) and not i_have_permission:
        raise ValueError(
            f"Permission required: '{cleaned}' appears to be a public hostname. "
            "Re-run with --i-have-permission only if you own or have written "
            "authorization to scan this target."
        )

    return cleaned


def validate_timeout(timeout: float) -> float:
    """Validate that the socket timeout in seconds is finite and strictly positive."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Invalid timeout: value must be a positive number (> 0 seconds).")
    return float(timeout)


def validate_threads(threads: int) -> int:
    """Validate that the worker thread count is within safe limits."""
    if isinstance(threads, bool) or not isinstance(threads, int) or threads < 1 or threads > MAX_THREADS:
        raise ValueError(
            f"Invalid thread count: must be an integer between 1 and {MAX_THREADS}."
        )
    return threads


def validate_rate_limit(rate_limit: float) -> float:
    """Validate that the rate limit delay/interval is finite and non-negative."""
    if (
        isinstance(rate_limit, bool)
        or not isinstance(rate_limit, (int, float))
        or not math.isfinite(rate_limit)
        or rate_limit < 0
    ):
        raise ValueError("Invalid rate limit: value cannot be negative.")
    return float(rate_limit)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the safe educational network scanner."""
    parser = argparse.ArgumentParser(
        prog="scanner",
        description=(
            "Safe educational network scanner. Scans localhost and private targets "
            "by default; public targets require --i-have-permission."
        ),
    )
    parser.add_argument(
        "target",
        help="Single IP address or hostname to validate/scan (no CIDR ranges).",
    )
    parser.add_argument(
        "--ports",
        default=None,
        help="Port specification: single, range, or comma-separated (default: top 100 TCP ports).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Connection timeout in seconds, must be > 0 (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Maximum worker threads, 1-{MAX_THREADS} (default: {DEFAULT_THREADS}).",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=DEFAULT_RATE_LIMIT,
        help=f"Maximum probes per second across threads, 0 for unlimited (default: {DEFAULT_RATE_LIMIT}).",
    )
    parser.add_argument(
        "--i-have-permission",
        action="store_true",
        help="Confirm written authorization before targeting public IP addresses or hostnames.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional output report path (.json or .csv only).",
    )
    parser.add_argument(
        "--log-file",
        default="scan.log",
        help="Local file path for basic UTC scan logs (default: scan.log).",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> ScanConfig:
    """Parse and validate CLI arguments into a ScanConfig instance."""
    from scanner.report import validate_log_path, validate_output_path
    from scanner.scan import TOP_100_PORTS

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        target = validate_target(args.target, i_have_permission=args.i_have_permission)
        ports = list(TOP_100_PORTS) if args.ports is None else parse_ports(args.ports)
        timeout = validate_timeout(args.timeout)
        threads = validate_threads(args.threads)
        rate_limit = validate_rate_limit(args.rate_limit)
        output_path = str(validate_output_path(args.output)) if args.output is not None else None
        log_file = str(validate_log_path(args.log_file))
    except ValueError as exc:
        parser.error(str(exc))

    return ScanConfig(
        target=target,
        ports=ports,
        timeout=timeout,
        threads=threads,
        rate_limit=rate_limit,
        i_have_permission=args.i_have_permission,
        output_path=output_path,
        log_file=log_file,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: validate arguments, scan TCP ports, report, and log."""
    from scanner.report import format_terminal_table, log_scan, utc_now_iso, write_report
    from scanner.scan import scan_target

    config = parse_args(argv)
    print(f"Scanning {config.target} ({len(config.ports)} TCP port(s))...")

    try:
        results = scan_target(
            config.target,
            ports=config.ports,
            timeout=config.timeout,
            threads=config.threads,
            rate_limit=config.rate_limit,
            i_have_permission=config.i_have_permission,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    timestamp_utc = utc_now_iso()
    print(format_terminal_table(config.target, results))
    log_scan(config.log_file, config.target, results, timestamp_utc=timestamp_utc)

    if config.output_path is not None:
        written = write_report(
            config.output_path,
            config.target,
            results,
            timestamp_utc=timestamp_utc,
        )
        print(f"Report saved to {written}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

