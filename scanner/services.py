"""Service mapping and safe passive banner grabbing using standard-library sockets."""

from __future__ import annotations

import socket

from scanner.cli import MAX_PORT, MIN_PORT, validate_target, validate_timeout

DEFAULT_BANNER_BYTES = 1024

COMMON_TCP_SERVICES: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def get_service_name(port: int) -> str:
    """Return the common service name for a TCP port, or 'Unknown' if unmapped."""
    if isinstance(port, bool) or not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
        raise ValueError(
            f"Invalid port {port!r}. Ports must be integers between {MIN_PORT} and {MAX_PORT}."
        )
    return COMMON_TCP_SERVICES.get(port, "Unknown")


def grab_banner(
    target: str,
    port: int,
    timeout: float = 1.0,
    max_bytes: int = DEFAULT_BANNER_BYTES,
    *,
    i_have_permission: bool = False,
) -> str:
    """Passively read up to max_bytes from an already-open TCP port without sending data."""
    validated_target = validate_target(target, i_have_permission=i_have_permission)
    if isinstance(port, bool) or not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
        raise ValueError(
            f"Invalid port {port!r}. Ports must be integers between {MIN_PORT} and {MAX_PORT}."
        )
    validated_timeout = validate_timeout(timeout)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer.")

    try:
        with socket.create_connection((validated_target, port), timeout=validated_timeout) as sock:
            if not hasattr(sock, "recv"):
                return ""
            sock.settimeout(validated_timeout)
            raw = sock.recv(max_bytes)
    except (TimeoutError, OSError):
        return ""

    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ").strip()


__all__ = [
    "COMMON_TCP_SERVICES",
    "DEFAULT_BANNER_BYTES",
    "get_service_name",
    "grab_banner",
]
