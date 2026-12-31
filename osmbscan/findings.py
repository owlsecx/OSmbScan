from __future__ import annotations

from typing import Dict, List

from .colours import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 45, "high": 25, "medium": 12, "low": 5, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "pass": 5,
}

CATEGORIES: Dict[str, str] = {
    "discovery":  "Port Discovery",
    "protocol":   "SMB Protocol",
    "signing":    "SMB Signing",
    "smbv1":      "SMBv1 Legacy",
    "netbios":    "NetBIOS Names",
    "session":    "Null / Guest Session",
    "shares":     "Share Exposure",
    "vuln":       "Vulnerability Hints",
}

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "") -> Dict[str, str]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def max_severity(findings: List[Dict[str, str]]) -> str:
    if not findings:
        return "info"
    return min((f.get("severity", "info") for f in findings),
               key=lambda s: _SEV_RANK.get(s, 9))
