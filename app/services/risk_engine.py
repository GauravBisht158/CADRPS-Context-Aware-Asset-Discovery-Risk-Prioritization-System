"""
Risk Scoring Engine
===================

Calculates contextual risk scores using the formula:

    Risk Score = Base CVSS  +  Criticality Weight  +  Exposure Weight

Then maps the numeric score to a risk level:
    0–3.9   → LOW
    4.0–6.9 → MEDIUM
    7.0–8.9 → HIGH
    9.0–10  → CRITICAL
"""
from typing import List, Dict, Tuple

# ── Weight tables ──────────────────────────────────────────────────────────────

CRITICALITY_WEIGHT: Dict[str, float] = {
    "critical": 2.5,
    "high": 1.5,
    "medium": 0.5,
    "low": 0.0,
}

ENVIRONMENT_WEIGHT: Dict[str, float] = {
    "production": 1.5,
    "staging": 0.5,
    "development": 0.0,
    "lab": 0.0,
}

# Extra weight if asset type commonly stores sensitive data
ASSET_TYPE_WEIGHT: Dict[str, float] = {
    "db_server": 1.0,
    "web_server": 0.5,
    "firewall": 0.5,
    "router": 0.3,
    "endpoint": 0.2,
    "unknown": 0.0,
}

# Base CVSS-like severity scores for auto-generated findings
SEVERITY_BASE_CVSS: Dict[str, float] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.5,
}

# Risky-port severities
PORT_SEVERITY: Dict[int, str] = {
    21: "high",       # FTP
    23: "critical",   # Telnet
    25: "medium",     # SMTP
    53: "medium",     # DNS
    110: "high",      # POP3
    135: "high",      # MSRPC
    139: "high",      # NetBIOS
    143: "high",      # IMAP
    445: "critical",  # SMB
    1433: "critical", # MSSQL
    1521: "critical", # Oracle
    3306: "high",     # MySQL
    3389: "high",     # RDP
    5432: "high",     # PostgreSQL
    5900: "high",     # VNC
    6379: "critical", # Redis
    8080: "medium",   # HTTP-Alt
    8443: "medium",   # HTTPS-Alt
    27017: "critical",# MongoDB
}


def severity_for_port(port: int) -> str:
    """Return severity string for a given port number."""
    return PORT_SEVERITY.get(port, "low")


def cvss_for_severity(severity: str) -> float:
    """Map severity label → base CVSS score."""
    return SEVERITY_BASE_CVSS.get(severity, 0.0)


def calculate_asset_risk(
    findings_severities: List[str],
    asset_criticality: str = "medium",
    asset_environment: str = "production",
    asset_type: str = "unknown",
) -> Tuple[float, str]:
    """
    Calculate composite risk score for an asset.

    Returns (score, level) where score ∈ [0, 10] and level is the label.
    """
    if not findings_severities:
        return 0.0, "LOW"

    # Use the highest CVSS among all findings
    base_cvss = max(cvss_for_severity(s) for s in findings_severities)

    crit_w = CRITICALITY_WEIGHT.get(asset_criticality, 0.0)
    env_w = ENVIRONMENT_WEIGHT.get(asset_environment, 0.0)
    type_w = ASSET_TYPE_WEIGHT.get(asset_type, 0.0)

    raw_score = base_cvss + crit_w + env_w + type_w
    # Clamp to 0–10
    score = round(min(max(raw_score, 0.0), 10.0), 1)

    level = _score_to_level(score)
    return score, level


def _score_to_level(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def rank_assets(assets_with_scores: List[Dict]) -> List[Dict]:
    """Sort assets by risk score descending (highest risk first)."""
    return sorted(assets_with_scores, key=lambda a: a.get("risk_score", 0), reverse=True)
