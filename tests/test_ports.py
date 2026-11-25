"""Unit tests for port specification parsing and validation."""

import pytest

from scanner.cli import parse_ports


def test_single_valid_port():
    assert parse_ports("80") == [80]
    assert parse_ports("1") == [1]
    assert parse_ports("65535") == [65535]


def test_valid_port_ranges():
    assert parse_ports("20-25") == [20, 21, 22, 23, 24, 25]
    assert parse_ports("443-443") == [443]


def test_comma_separated_and_mixed_ports():
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("443, 20-22, 80") == [20, 21, 22, 80, 443]


def test_duplicate_ports_removed():
    assert parse_ports("80,22,80,22") == [22, 80]
    assert parse_ports("20-23,21-24,22") == [20, 21, 22, 23, 24]


@pytest.mark.parametrize(
    "bad_port",
    [
        "",
        "   ",
        "0",
        "65536",
        "-80",
        "+80",
        "abc",
        "80.5",
        "80,",
        ",80",
        "22,,80",
    ],
)
def test_invalid_ports(bad_port):
    with pytest.raises(ValueError):
        parse_ports(bad_port)


@pytest.mark.parametrize(
    "bad_range",
    [
        "25-20",
        "0-10",
        "80-65536",
        "-80",
        "80-",
        "-",
        "20-25-30",
        "20-abc",
        "abc-80",
    ],
)
def test_malformed_ranges(bad_range):
    with pytest.raises(ValueError):
        parse_ports(bad_range)
