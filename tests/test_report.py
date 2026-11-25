"""Unit tests for terminal tables, JSON/CSV reports, and local scan logging."""

from __future__ import annotations

import csv
import json
import re
import socket
import threading

import pytest

from scanner.cli import main, parse_args
from scanner.report import (
    CSV_HEADERS,
    format_terminal_table,
    log_scan,
    utc_now_iso,
    validate_output_path,
    write_csv_report,
    write_json_report,
    write_report,
)
from scanner.scan import PortScanResult

_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _sample_results() -> list[PortScanResult]:
    return [
        PortScanResult(
            port=23,
            state="open",
            error=None,
            service="Telnet",
            banner="Welcome\x1b[31m Telnet",
            risk="High",
            risk_reason="Unencrypted remote access",
        ),
        PortScanResult(
            port=22,
            state="closed",
            error=None,
            service="SSH",
            banner="",
            risk="None",
            risk_reason="Port is closed; no exposed service detected",
        ),
        PortScanResult(
            port=80,
            state="open",
            error=None,
            service="HTTP",
            banner="=CMD('calc')",
            risk="Medium",
            risk_reason="Unencrypted web traffic",
        ),
    ]


def test_utc_timestamp_format():
    ts = utc_now_iso()
    assert _UTC_ISO_RE.fullmatch(ts)


def test_terminal_table_output_shows_open_ports_banners_and_risk_reasons():
    output = format_terminal_table("127.0.0.1", _sample_results())
    assert "PORT" in output
    assert "SERVICE" in output
    assert "RISK REASON" in output
    assert "23/tcp  open" in output
    assert "80/tcp  open" in output
    assert "Telnet" in output
    assert "Unencrypted remote access" in output
    assert "Unencrypted web traffic" in output
    # ANSI escape sequences should be neutralized from terminal output.
    assert "\x1b" not in output
    assert "22/tcp" not in output
    assert "Scan complete: 2 open / 3 scanned." in output


def test_empty_scan_results_across_outputs(tmp_path):
    table = format_terminal_table("127.0.0.1", [])
    assert "No open TCP ports found." in table
    assert "0 open / 0 scanned." in table

    json_path = write_json_report(tmp_path / "empty.json", "127.0.0.1", [])
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["target"] == "127.0.0.1"
    assert _UTC_ISO_RE.fullmatch(data["timestamp_utc"])
    assert data["ports_scanned"] == []
    assert data["open_ports"] == []
    assert data["results"] == []

    csv_path = write_csv_report(tmp_path / "empty.csv", "127.0.0.1", [])
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows == [list(CSV_HEADERS)]

    log_path = log_scan(tmp_path / "empty.log", "127.0.0.1", [])
    log_text = log_path.read_text(encoding="utf-8")
    assert "ports_scanned=0" in log_text
    assert "open_ports=0" in log_text


def test_json_report_creation_and_schema(tmp_path):
    out_file = tmp_path / "nested" / "report.json"
    written = write_report(out_file, "127.0.0.1", _sample_results())
    assert written == out_file
    assert written.exists()

    data = json.loads(written.read_text(encoding="utf-8"))
    assert data["target"] == "127.0.0.1"
    assert _UTC_ISO_RE.fullmatch(data["timestamp_utc"])
    assert data["ports_scanned"] == [22, 23, 80]
    assert data["ports_scanned_count"] == 3
    assert data["open_ports_count"] == 2
    assert [entry["port"] for entry in data["open_ports"]] == [23, 80]

    telnet_entry = data["open_ports"][0]
    assert telnet_entry["service"] == "Telnet"
    assert telnet_entry["risk"] == "High"
    assert telnet_entry["risk_reason"] == "Unencrypted remote access"
    assert "\x1b" not in telnet_entry["banner"]


def test_csv_report_creation_headers_determinism_and_safe_escaping(tmp_path):
    out_file = tmp_path / "report.csv"
    written = write_report(out_file, "127.0.0.1", _sample_results())
    assert written == out_file

    with written.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))

    assert rows[0] == list(CSV_HEADERS)
    assert len(rows) == 4  # header + 3 scanned ports sorted by port (22, 23, 80)
    assert [int(row[2]) for row in rows[1:]] == [22, 23, 80]
    assert _UTC_ISO_RE.fullmatch(rows[1][1])

    # Port 80 had banner "=CMD('calc')" which must be neutralized against CSV formula execution.
    port80_row = rows[3]
    assert port80_row[4] == "HTTP"
    assert port80_row[5].startswith("'")
    assert port80_row[6] == "Medium"
    assert port80_row[7] == "Unencrypted web traffic"


@pytest.mark.parametrize(
    "bad_output",
    [
        "report.pdf",
        "report.txt",
        "report.xml",
        "report",
        "",
        "   ",
    ],
)
def test_unsupported_output_extensions_rejected(bad_output):
    with pytest.raises(ValueError):
        validate_output_path(bad_output)

    with pytest.raises(SystemExit):
        parse_args(["127.0.0.1", "--output", bad_output])


def test_scan_log_creation_and_no_sensitive_banner_logged(tmp_path):
    log_file = tmp_path / "logs" / "scan.log"
    written = log_scan(log_file, "127.0.0.1", _sample_results())
    assert written == log_file

    content = written.read_text(encoding="utf-8").strip()
    assert "target=127.0.0.1" in content
    assert "ports_scanned=3" in content
    assert "open_ports=2" in content
    ts = content.split(" | ")[0]
    assert _UTC_ISO_RE.fullmatch(ts)
    assert "CMD" not in content
    assert "Welcome" not in content


def test_cli_end_to_end_local_socket_writes_report_and_log(tmp_path, capsys):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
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
                conn.sendall(b"220 Local Banner\r\n")
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        out_json = tmp_path / "local.json"
        log_file = tmp_path / "local_scan.log"
        exit_code = main([
            "127.0.0.1",
            "--ports",
            str(port),
            "--timeout",
            "1.0",
            "--output",
            str(out_json),
            "--log-file",
            str(log_file),
        ])
        captured = capsys.readouterr()

        assert exit_code == 0
        assert f"{port}/tcp  open" in captured.out
        assert "220 Local Banner" in captured.out
        assert out_json.exists()
        assert log_file.exists()

        report_data = json.loads(out_json.read_text(encoding="utf-8"))
        assert report_data["target"] == "127.0.0.1"
        assert report_data["open_ports"][0]["banner"] == "220 Local Banner"
        assert report_data["open_ports"][0]["risk"] == "Low"
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_report_cli_preserves_permission_gate(tmp_path, monkeypatch):
    def _fail_if_called(*args, **kwargs):
        raise AssertionError("External network connection should not be attempted")

    monkeypatch.setattr(socket, "create_connection", _fail_if_called)

    with pytest.raises(SystemExit):
        parse_args(["8.8.8.8", "--output", str(tmp_path / "pub.json")])
