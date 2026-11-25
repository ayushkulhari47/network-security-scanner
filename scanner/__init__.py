"""Safe educational network scanner package."""

from scanner.report import (
    format_terminal_table,
    log_scan,
    write_csv_report,
    write_json_report,
    write_report,
)
from scanner.risk import RiskAssessment, assess_risk
from scanner.scan import PortScanResult, TOP_100_PORTS, scan_port, scan_target
from scanner.services import COMMON_TCP_SERVICES, get_service_name, grab_banner

__all__ = [
    "COMMON_TCP_SERVICES",
    "PortScanResult",
    "RiskAssessment",
    "TOP_100_PORTS",
    "assess_risk",
    "cli",
    "format_terminal_table",
    "get_service_name",
    "grab_banner",
    "log_scan",
    "report",
    "risk",
    "scan",
    "scan_port",
    "scan_target",
    "services",
    "write_csv_report",
    "write_json_report",
    "write_report",
]

__version__ = "0.1.0"
