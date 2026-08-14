from __future__ import annotations

from typing import Any, Dict, List


def _s(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _n(value: Any, fallback: int = 0) -> int:
    try:
        if value is None or value == "":
            return fallback
        return int(float(value))
    except Exception:
        return fallback


WAZUH_SIGNAL_KEYWORDS = (
    "authentication failure",
    "authentication failed",
    "failed password",
    "invalid user",
    "brute force",
    "rootcheck",
    "rootkit",
    "trojan",
    "malware",
    "promiscuous",
    "sniffing",
    "apparmor",
    "selinux",
    "service exited due to a failure",
    "systemd: service exited",
    "agent disconnected",
    "agent stopped",
    "sca",
    "integrity",
    "syscheck",
    "file added",
    "file modified",
    "file deleted",
    "s-xdr test",
)

WAZUH_NOISE_KEYWORDS = (
    "pam: login session opened",
    "pam: login session closed",
    "successful sudo to root executed",
    "session opened for user",
    "session closed for user",
    "sudo: session opened",
    "sudo: session closed",
    "received disconnect",
)

NETWORK_NOISE_HOST_PARTS = (
    "connectivity-check.ubuntu.com",
    "telemetry.nextjs.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "snapcraft.io",
    "cdn.fwupd.org",
    "registry.npmjs.org",
    "clients6.google.com",
    "googleapis.com",
    "cloudfront.net",
    "openai.com",
    "oaiusercontent.com",
)

NETWORK_SIGNAL_KEYWORDS = (
    "s-xdr test",
    "trojan",
    "malware",
    "exploit",
    "attack",
    "scan",
    "shell",
    "command",
    "cve-",
    "brute",
    "botnet",
    "policy",
    "dns tunneling",
    "suspicious",
    "sql injection",
    "xss",
)


def signal(is_signal: bool, score: int, noise_score: int, reason: str, disposition: str | None = None) -> Dict[str, Any]:
    return {
        "is_signal": bool(is_signal),
        "score": max(0, min(100, _n(score))),
        "noise_score": max(0, min(100, _n(noise_score))),
        "reason": reason,
        "disposition": disposition or ("signal" if is_signal else "noisy_context"),
    }


def evaluate_wazuh_signal(rule_name: str, severity: int, groups: List[str] | None = None) -> Dict[str, Any]:
    text = _s(rule_name).lower()
    sev = _n(severity)
    groups_l = {str(x).lower() for x in (groups or [])}

    if "s-xdr test" in text:
        return signal(True, 90, 0, "lab/test signal")

    if any(k in text for k in WAZUH_NOISE_KEYWORDS) and sev < 8:
        return signal(False, 0, 80, "routine wazuh session noise")

    if sev >= 9:
        return signal(True, 95, 0, "critical wazuh severity")

    if any(k in text for k in WAZUH_SIGNAL_KEYWORDS):
        if "sca" in groups_l and sev < 7:
            return signal(False, 0, 60, "low severity SCA/compliance context")
        return signal(True, max(60, sev * 10), 0, "wazuh security keyword")

    if "rootcheck" in groups_l and sev >= 4:
        return signal(True, max(65, sev * 10), 0, "wazuh rootcheck")

    if {"authentication_failed", "authentication_failures"} & groups_l and sev >= 4:
        return signal(True, max(60, sev * 10), 0, "wazuh authentication failure")

    if sev >= 7:
        return signal(True, max(70, sev * 10), 10, "high wazuh severity")

    return signal(False, 0, 50, "low value wazuh event")


def evaluate_suricata_signal(event_type: str, rule_name: str, severity: int, host_text: str = "") -> Dict[str, Any]:
    et = _s(event_type, "unknown").lower()
    rule_l = _s(rule_name).lower()
    host_l = _s(host_text).lower()
    sev = _n(severity)

    if "s-xdr test" in rule_l or "s-xdr test" in host_l:
        return signal(True, 90, 0, "lab/test signal")

    if et in {"dns", "http", "tls"}:
        if any(k in host_l or k in rule_l for k in NETWORK_SIGNAL_KEYWORDS):
            return signal(True, 55, 15, "suspicious network telemetry")
        return signal(False, 0, 90, "routine network telemetry")

    if et == "alert":
        if any(k in host_l for k in NETWORK_NOISE_HOST_PARTS) and not any(k in rule_l for k in NETWORK_SIGNAL_KEYWORDS):
            return signal(False, 0, 80, "known noisy network destination")
        if any(k in rule_l for k in NETWORK_SIGNAL_KEYWORDS):
            return signal(True, 80, 0, "suricata security signature")
        return signal(True, max(65, sev * 10), 10, "suricata alert")

    return signal(False, 0, 60, "low value network event")
