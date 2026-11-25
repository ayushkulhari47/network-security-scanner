"""Unit tests for safe local TCP connect scanning."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from scanner.scan import TOP_100_PORTS, PortScanResult, scan_port, scan_target


def _reserve_unused_local_port() -> int:
    """Find an unused TCP port on 127.0.0.1 and release it immediately."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def local_tcp_server():
    """Start a local TCP listener on 127.0.0.1 and clean it up after the test."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    port = server.getsockname()[1]
    stop_event = threading.Event()

    def _accept_loop() -> None:
        server.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.close()

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


def test_top_100_ports_constant_is_valid():
    assert len(TOP_100_PORTS) == 100
    assert len(set(TOP_100_PORTS)) == 100
    assert list(TOP_100_PORTS) == sorted(TOP_100_PORTS)
    assert all(1 <= port <= 65535 for port in TOP_100_PORTS)


def test_open_local_port_detected(local_tcp_server):
    result = scan_port("127.0.0.1", local_tcp_server, timeout=1.0)
    assert isinstance(result, PortScanResult)
    assert result.port == local_tcp_server
    assert result.state == "open"
    assert result.error is None


def test_closed_local_port_reported_closed():
    closed_port = _reserve_unused_local_port()
    result = scan_port("127.0.0.1", closed_port, timeout=1.0)
    assert result.port == closed_port
    assert result.state == "closed"


def test_timeout_behavior_reported_and_timeout_forwarded(monkeypatch):
    seen_timeouts: list[float] = []

    def _fake_create_connection(address, timeout=None):
        seen_timeouts.append(timeout)
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr(socket, "create_connection", _fake_create_connection)
    result = scan_port("127.0.0.1", 80, timeout=0.25)
    assert seen_timeouts == [0.25]
    assert result.port == 80
    assert result.state == "closed"
    assert result.error == "timed out"


def test_scan_multiple_local_ports(local_tcp_server):
    closed_a = _reserve_unused_local_port()
    closed_b = _reserve_unused_local_port()
    while closed_b in (local_tcp_server, closed_a):
        closed_b = _reserve_unused_local_port()

    ports = [closed_b, local_tcp_server, closed_a]
    results = scan_target("127.0.0.1", ports=ports, timeout=1.0, threads=3, rate_limit=0.0)

    assert [r.port for r in results] == sorted(ports)
    by_port = {r.port: r for r in results}
    assert by_port[local_tcp_server].state == "open"
    assert by_port[closed_a].state == "closed"
    assert by_port[closed_b].state == "closed"


def test_thread_limit_is_respected(monkeypatch):
    lock = threading.Lock()
    active = 0
    peak_active = 0

    class _DummyConn:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def _slow_connect(address, timeout=None):
        nonlocal active, peak_active
        with lock:
            active += 1
            peak_active = max(peak_active, active)
        try:
            time.sleep(0.03)
            return _DummyConn()
        finally:
            with lock:
                active -= 1

    monkeypatch.setattr(socket, "create_connection", _slow_connect)

    results = scan_target(
        "127.0.0.1",
        ports=[8001, 8002, 8003, 8004, 8005, 8006],
        timeout=1.0,
        threads=2,
        rate_limit=0.0,
    )
    assert len(results) == 6
    assert peak_active <= 2


def test_rate_limit_configuration_is_accepted_and_paces_probes(monkeypatch):
    timestamps: list[float] = []

    class _DummyConn:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def _timed_connect(address, timeout=None):
        timestamps.append(time.monotonic())
        return _DummyConn()

    monkeypatch.setattr(socket, "create_connection", _timed_connect)

    start = time.monotonic()
    results = scan_target(
        "127.0.0.1",
        ports=[9001, 9002, 9003, 9004],
        timeout=1.0,
        threads=4,
        rate_limit=20.0,  # 20 probes/sec => ~0.05s between starts => >= ~0.15s for 4 probes
    )
    elapsed = time.monotonic() - start
    assert len(results) == 4
    assert all(r.state == "open" for r in results)
    assert elapsed >= 0.10


def test_scan_enforces_permission_gate_and_validation(monkeypatch):
    called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("External network connection should not be attempted")

    monkeypatch.setattr(socket, "create_connection", _fail_if_called)

    with pytest.raises(ValueError, match="Permission required"):
        scan_port("8.8.8.8", 80, timeout=0.5)

    with pytest.raises(ValueError, match="Permission required"):
        scan_target("example.com", ports=[80], timeout=0.5, threads=1, rate_limit=0.0)

    with pytest.raises(ValueError):
        scan_target("127.0.0.1", ports=[80], timeout=0, threads=1, rate_limit=0.0)

    with pytest.raises(ValueError):
        scan_target("127.0.0.1", ports=[80], timeout=0.5, threads=0, rate_limit=0.0)

    with pytest.raises(ValueError):
        scan_target("127.0.0.1", ports=[80], timeout=0.5, threads=1, rate_limit=-1.0)

    assert called is False


def test_cli_defaults_to_top_100_ports_and_prints_open_ports(local_tcp_server, capsys):
    from scanner.cli import main, parse_args

    default_cfg = parse_args(["127.0.0.1"])
    assert default_cfg.ports == list(TOP_100_PORTS)

    closed_port = _reserve_unused_local_port()
    exit_code = main(["127.0.0.1", "--ports", f"{local_tcp_server},{closed_port}", "--timeout", "1.0"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert f"{local_tcp_server}/tcp  open" in captured.out
    assert "1 open / 2 scanned." in captured.out
