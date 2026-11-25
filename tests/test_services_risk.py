"""Unit tests for service mapping, safe local banner grabbing, and risk ratings."""

from __future__ import annotations

import socket
import threading

import pytest

from scanner.risk import assess_risk
from scanner.scan import scan_port, scan_target
from scanner.services import get_service_name, grab_banner


def _start_local_banner_server(payload: bytes | None = None, hold_open_event: threading.Event | None = None):
    """Start a local TCP server on 127.0.0.1 that optionally sends a banner."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    stop_event = threading.Event()

    def _serve() -> None:
        server.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                if payload:
                    conn.sendall(payload)
                if hold_open_event is not None:
                    hold_open_event.wait(timeout=2.0)
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return server, port, stop_event, thread


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (21, "FTP"),
        (22, "SSH"),
        (23, "Telnet"),
        (25, "SMTP"),
        (53, "DNS"),
        (80, "HTTP"),
        (110, "POP3"),
        (143, "IMAP"),
        (443, "HTTPS"),
        (445, "SMB"),
        (3306, "MySQL"),
        (3389, "RDP"),
    ],
)
def test_common_port_to_service_mappings(port, expected):
    assert get_service_name(port) == expected


@pytest.mark.parametrize("port", [31337, 45678, 65000])
def test_unknown_port_mapping(port):
    assert get_service_name(port) == "Unknown"


def test_risk_ratings_for_services():
    telnet = assess_risk("Telnet")
    assert telnet.level == "High"
    assert "unencrypted" in telnet.reason.lower()
    assert "vulnerable" not in telnet.reason.lower()

    rdp = assess_risk("RDP")
    assert rdp.level == "High"

    smb = assess_risk("SMB")
    assert smb.level == "High"

    mysql = assess_risk("MySQL")
    assert mysql.level == "High"

    ftp = assess_risk("FTP")
    assert ftp.level == "Medium"
    assert "encryption" in ftp.reason.lower()

    http = assess_risk("HTTP")
    assert http.level == "Medium"

    smtp = assess_risk("SMTP")
    assert smtp.level == "Medium"

    ssh = assess_risk("SSH")
    assert ssh.level == "Low"

    https = assess_risk("HTTPS")
    assert https.level == "Low"
    assert "encrypted" in https.reason.lower()

    unknown = assess_risk("Unknown")
    assert unknown.level == "Low"
    assert "unknown" in unknown.reason.lower()
    assert "vulnerable" not in unknown.reason.lower()


def test_banner_returned_by_local_tcp_server():
    server, port, stop_event, thread = _start_local_banner_server(
        payload=b"220 Test FTP Banner\xff\r\n"
    )
    try:
        banner = grab_banner("127.0.0.1", port, timeout=1.0, max_bytes=64)
        assert banner == "220 Test FTP Banner\ufffd"

        result = scan_port("127.0.0.1", port, timeout=1.0)
        assert result.state == "open"
        assert result.service == "Unknown"
        assert result.banner == "220 Test FTP Banner\ufffd"
        assert result.risk == "Low"
        assert "unknown" in result.risk_reason.lower()
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_banner_limited_to_max_bytes():
    server, port, stop_event, thread = _start_local_banner_server(
        payload=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )
    try:
        banner = grab_banner("127.0.0.1", port, timeout=1.0, max_bytes=10)
        assert banner == "ABCDEFGHIJ"
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_empty_banner_when_local_server_sends_nothing():
    server, port, stop_event, thread = _start_local_banner_server(payload=None)
    try:
        banner = grab_banner("127.0.0.1", port, timeout=1.0)
        assert banner == ""
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_banner_timeout_handling_on_silent_local_server():
    hold_open = threading.Event()
    server, port, stop_event, thread = _start_local_banner_server(
        payload=None,
        hold_open_event=hold_open,
    )
    try:
        banner = grab_banner("127.0.0.1", port, timeout=0.15)
        assert banner == ""
    finally:
        hold_open.set()
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_grab_banner_and_scan_block_public_targets_without_permission(monkeypatch):
    def _fail_if_called(*args, **kwargs):
        raise AssertionError("External network connection should not be attempted")

    monkeypatch.setattr(socket, "create_connection", _fail_if_called)

    with pytest.raises(ValueError, match="Permission required"):
        grab_banner("8.8.8.8", 80, timeout=0.5)

    with pytest.raises(ValueError, match="Permission required"):
        scan_target("example.com", ports=[22, 80], timeout=0.5, threads=2, rate_limit=0.0)


def test_closed_port_skips_banner_grab_and_reports_service_and_none_risk(monkeypatch):
    def _refuse(*args, **kwargs):
        raise ConnectionRefusedError("refused")

    def _fail_banner(*args, **kwargs):
        raise AssertionError("grab_banner must not be called on closed ports")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr("scanner.scan.grab_banner", _fail_banner)

    result = scan_port("127.0.0.1", 23, timeout=0.5)
    assert result.port == 23
    assert result.state == "closed"
    assert result.service == "Telnet"
    assert result.banner == ""
    assert result.risk == "None"
    assert "closed" in result.risk_reason.lower()
