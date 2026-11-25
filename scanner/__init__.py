"""Safe educational network scanner package."""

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
    "get_service_name",
    "grab_banner",
    "report",
    "risk",
    "scan",
    "scan_port",
    "scan_target",
    "services",
]

__version__ = "0.1.0"
