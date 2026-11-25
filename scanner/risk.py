"""Basic exposure-risk classification for detected TCP services."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RiskAssessment:
    """Basic service exposure-risk rating and one-line explanation."""

    level: str
    reason: str


_SERVICE_RISK_MAP: dict[str, RiskAssessment] = {
    "Telnet": RiskAssessment("High", "Unencrypted remote access"),
    "RDP": RiskAssessment("High", "Remote desktop exposure"),
    "SMB": RiskAssessment("High", "File-sharing service exposure"),
    "MySQL": RiskAssessment("High", "Database service exposed"),
    "FTP": RiskAssessment("Medium", "Credentials may be transmitted without encryption"),
    "HTTP": RiskAssessment("Medium", "Unencrypted web traffic"),
    "SMTP": RiskAssessment("Medium", "Mail service exposure"),
    "POP3": RiskAssessment("Medium", "Unencrypted mail retrieval"),
    "IMAP": RiskAssessment("Medium", "Unencrypted mail access"),
    "SSH": RiskAssessment("Low", "Encrypted remote access"),
    "HTTPS": RiskAssessment("Low", "Encrypted web traffic"),
    "DNS": RiskAssessment("Low", "Standard name resolution service"),
}

_UNKNOWN_RISK = RiskAssessment(
    "Low",
    "Unknown service exposure; manual verification recommended",
)
_OTHER_SERVICE_RISK = RiskAssessment(
    "Low",
    "Exposed service; verify configuration and access controls",
)
_CLOSED_PORT_RISK = RiskAssessment(
    "None",
    "Port is closed; no exposed service detected",
)


def assess_risk(service: str, state: str = "open") -> RiskAssessment:
    """Return a basic exposure-risk rating (not a vulnerability claim) for a service."""
    if state != "open":
        return _CLOSED_PORT_RISK

    normalized = (service or "").strip()
    if not normalized or normalized.lower() == "unknown":
        return _UNKNOWN_RISK

    if normalized in _SERVICE_RISK_MAP:
        return _SERVICE_RISK_MAP[normalized]

    for name, assessment in _SERVICE_RISK_MAP.items():
        if name.lower() == normalized.lower():
            return assessment

    return _OTHER_SERVICE_RISK


__all__ = [
    "RiskAssessment",
    "assess_risk",
]
