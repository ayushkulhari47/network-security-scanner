"""Safe educational network scanner package."""

from scanner.scan import PortScanResult, TOP_100_PORTS, scan_port, scan_target

__all__ = [
    "PortScanResult",
    "TOP_100_PORTS",
    "cli",
    "report",
    "risk",
    "scan",
    "scan_port",
    "scan_target",
    "services",
]

__version__ = "0.1.0"
