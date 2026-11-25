"""Unit tests for target, CLI option, and permission validation."""

import pytest

from scanner.cli import (
    MAX_THREADS,
    parse_args,
    validate_rate_limit,
    validate_target,
    validate_threads,
    validate_timeout,
)


@pytest.mark.parametrize(
    "target",
    [
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "::1",
    ],
)
def test_localhost_and_loopback_accepted_by_default(target):
    assert validate_target(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "10.0.0.1",
        "172.16.0.10",
        "192.168.1.50",
        "fd00::1",
        "printer.local",
        "api.internal",
        "intranet",
    ],
)
def test_private_ips_and_hostnames_accepted_by_default(target):
    assert validate_target(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "example.com",
        "scanme.nmap.org",
    ],
)
def test_public_targets_rejected_without_permission(target):
    with pytest.raises(ValueError, match="Permission required"):
        validate_target(target, i_have_permission=False)


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "example.com",
        "scanme.nmap.org",
    ],
)
def test_public_targets_accepted_with_permission(target):
    assert validate_target(target, i_have_permission=True) == target


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "-192.168.1.1",
        "--script=vuln",
        "192.168.1.0/24",
        "10.0.0.0/8",
        "::1/128",
        "999.999.999.999",
        "192.168.1",
        "2001:db8:::1",
        "0.0.0.0",
        "224.0.0.1",
        "bad host",
        "invalid_host.local",
        ".example.com",
        "example.com.",
        "bad..host.local",
        "-bad.local",
        "host.123",
    ],
)
def test_invalid_targets_rejected_even_with_permission(bad_target):
    with pytest.raises(ValueError):
        validate_target(bad_target, i_have_permission=False)
    with pytest.raises(ValueError):
        validate_target(bad_target, i_have_permission=True)


@pytest.mark.parametrize("bad_timeout", [0, 0.0, -1, -0.5, float("nan"), float("inf"), True])
def test_invalid_timeout(bad_timeout):
    with pytest.raises(ValueError, match="timeout"):
        validate_timeout(bad_timeout)


def test_valid_timeout():
    assert validate_timeout(0.5) == 0.5
    assert validate_timeout(2) == 2.0


@pytest.mark.parametrize("bad_threads", [0, -5, MAX_THREADS + 1, 1.5, True])
def test_invalid_thread_count(bad_threads):
    with pytest.raises(ValueError, match="thread"):
        validate_threads(bad_threads)


def test_valid_thread_count():
    assert validate_threads(1) == 1
    assert validate_threads(MAX_THREADS) == MAX_THREADS


@pytest.mark.parametrize("bad_rate", [-0.1, -1, float("nan"), float("inf"), True])
def test_invalid_rate_limit(bad_rate):
    with pytest.raises(ValueError, match="rate limit"):
        validate_rate_limit(bad_rate)


def test_valid_rate_limit():
    assert validate_rate_limit(0) == 0.0
    assert validate_rate_limit(2.5) == 2.5


def test_cli_parse_args_accepts_public_only_with_permission_flag():
    with pytest.raises(SystemExit):
        parse_args(["example.com"])

    cfg = parse_args(["example.com", "--ports", "22,80", "--i-have-permission"])
    assert cfg.target == "example.com"
    assert cfg.ports == [22, 80]
    assert cfg.i_have_permission is True


def test_cli_parse_args_rejects_leading_dash_and_invalid_numeric_flags():
    with pytest.raises(SystemExit):
        parse_args(["--", "-badtarget"])
    with pytest.raises(SystemExit):
        parse_args(["localhost", "--timeout", "0"])
    with pytest.raises(SystemExit):
        parse_args(["localhost", "--threads", "0"])
    with pytest.raises(SystemExit):
        parse_args(["localhost", "--rate-limit", "-1"])
