"""Safe educational TCP connect port scanner using Python standard-library sockets."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import socket
import threading
import time
from typing import Iterable

from scanner.cli import (
    MAX_PORT,
    MIN_PORT,
    validate_rate_limit,
    validate_target,
    validate_threads,
    validate_timeout,
)
from scanner.risk import assess_risk
from scanner.services import get_service_name, grab_banner

TOP_100_PORTS: tuple[int, ...] = (
    20, 21, 22, 23, 25, 26, 53, 69, 80, 81,
    88, 110, 111, 113, 119, 135, 139, 143, 161, 179,
    199, 389, 443, 445, 465, 500, 512, 513, 514, 515,
    543, 544, 548, 554, 587, 631, 636, 646, 873, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2375, 2376,
    2717, 3000, 3128, 3306, 3389, 3690, 4444, 4899, 5000, 5001,
    5060, 5432, 5631, 5666, 5800, 5900, 5901, 6000, 6001, 6379,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000,
    9090, 9100, 9200, 9999, 10000, 11211, 27017, 32768, 49152, 49153,
)


@dataclass(frozen=True)
class PortScanResult:
    """Structured result for a single TCP port probe, service mapping, and risk rating."""

    port: int
    state: str
    error: str | None = None
    service: str = "Unknown"
    banner: str = ""
    risk: str = "Low"
    risk_reason: str = ""


class _RateLimiter:
    """Thread-safe pacing limiter for connection attempts per second."""

    def __init__(self, rate_limit: float) -> None:
        self._interval = (1.0 / rate_limit) if rate_limit > 0 else 0.0
        self._lock = threading.Lock()
        self._next_time = 0.0

    def wait(self) -> None:
        """Sleep outside the lock if needed to enforce the configured rate."""
        if self._interval <= 0.0:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next_time:
                delay = self._next_time - now
                self._next_time += self._interval
            else:
                delay = 0.0
                self._next_time = now + self._interval
        if delay > 0.0:
            time.sleep(delay)


def _validate_port(port: int) -> int:
    """Validate that a single port is an integer between 1 and 65535."""
    if isinstance(port, bool) or not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
        raise ValueError(
            f"Invalid port {port!r}. Ports must be integers between {MIN_PORT} and {MAX_PORT}."
        )
    return port


def _validate_ports(ports: Iterable[int] | None) -> list[int]:
    """Validate and deduplicate a port iterable, defaulting to TOP_100_PORTS."""
    if ports is None:
        return list(TOP_100_PORTS)
    validated = sorted({_validate_port(port) for port in ports})
    if not validated:
        raise ValueError("At least one TCP port must be provided to scan.")
    return validated


def _probe_tcp_port(
    target: str,
    port: int,
    timeout: float,
    *,
    i_have_permission: bool = False,
) -> PortScanResult:
    """Perform a TCP connect probe, then enrich open ports with banner and risk rating."""
    service = get_service_name(port)
    error: str | None = None
    state = "closed"

    try:
        with socket.create_connection((target, port), timeout=timeout):
            state = "open"
    except ConnectionRefusedError:
        error = None
    except TimeoutError:
        error = "timed out"
    except OSError as exc:
        error = str(exc)

    banner = ""
    if state == "open":
        banner = grab_banner(
            target,
            port,
            timeout=timeout,
            i_have_permission=i_have_permission,
        )

    assessment = assess_risk(service, state=state)
    return PortScanResult(
        port=port,
        state=state,
        error=error,
        service=service,
        banner=banner,
        risk=assessment.level,
        risk_reason=assessment.reason,
    )


def scan_port(
    target: str,
    port: int,
    timeout: float = 1.0,
    *,
    i_have_permission: bool = False,
) -> PortScanResult:
    """Scan a single TCP port using a validated TCP connect probe."""
    validated_target = validate_target(target, i_have_permission=i_have_permission)
    validated_port = _validate_port(port)
    validated_timeout = validate_timeout(timeout)
    return _probe_tcp_port(
        validated_target,
        validated_port,
        validated_timeout,
        i_have_permission=i_have_permission,
    )


def scan_target(
    target: str,
    ports: Iterable[int] | None = None,
    timeout: float = 1.0,
    threads: int = 20,
    rate_limit: float = 0.0,
    *,
    i_have_permission: bool = False,
) -> list[PortScanResult]:
    """Concurrently TCP-connect scan validated ports on a validated target."""
    validated_target = validate_target(target, i_have_permission=i_have_permission)
    validated_ports = _validate_ports(ports)
    validated_timeout = validate_timeout(timeout)
    validated_threads = validate_threads(threads)
    validated_rate_limit = validate_rate_limit(rate_limit)

    limiter = _RateLimiter(validated_rate_limit)
    worker_count = min(validated_threads, len(validated_ports))

    def _worker(port: int) -> PortScanResult:
        limiter.wait()
        return _probe_tcp_port(
            validated_target,
            port,
            validated_timeout,
            i_have_permission=i_have_permission,
        )

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        results = list(executor.map(_worker, validated_ports))

    results.sort(key=lambda item: item.port)
    return results


__all__ = [
    "PortScanResult",
    "TOP_100_PORTS",
    "scan_port",
    "scan_target",
]
