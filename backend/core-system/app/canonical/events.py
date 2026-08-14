from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List

from .signal_policy import evaluate_suricata_signal, evaluate_wazuh_signal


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


def _nested(obj: Dict[str, Any], *path: str) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _raw(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("raw")
    return raw if isinstance(raw, dict) else event


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _pick_time(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    for value in (
        event.get("event_timestamp"),
        event.get("timestamp"),
        event.get("@timestamp"),
        raw.get("@timestamp"),
        raw.get("timestamp"),
        event.get("ingested_at"),
    ):
        text = _s(value)
        if text:
            return text
    return _now_iso()


def _rule_groups(event: Dict[str, Any]) -> List[str]:
    groups = event.get("groups") or _nested(_raw(event), "rule", "groups") or []
    if isinstance(groups, list):
        return [_s(x) for x in groups if _s(x)]
    return []


def _wazuh_rule_name(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    return _s(
        event.get("rule")
        or event.get("alert")
        or _nested(raw, "rule", "description")
        or _nested(raw, "rule", "name")
        or "Unknown"
    )


def _suricata_rule_name(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    alert = raw.get("alert") if isinstance(raw, dict) else None
    dns = raw.get("dns") if isinstance(raw, dict) else None

    if _s(event.get("rule") or event.get("alert")):
        return _s(event.get("rule") or event.get("alert"))

    if isinstance(alert, dict):
        return _s(alert.get("signature") or alert.get("category") or "Suricata Alert")

    if isinstance(dns, dict):
        queries = dns.get("queries") or []
        if isinstance(queries, list) and queries and isinstance(queries[0], dict):
            rrname = _s(queries[0].get("rrname"))
            if rrname:
                return f"DNS query: {rrname}"
        rrname = _s(dns.get("rrname") or dns.get("query"))
        if rrname:
            return f"DNS query: {rrname}"

    return _s(event.get("event_type") or raw.get("event_type") or "Suricata Event")


def _extract_domain(raw: Dict[str, Any], event: Dict[str, Any]) -> str:
    for value in (event.get("host"), event.get("domain")):
        if _s(value):
            return _s(value)

    dns = raw.get("dns") if isinstance(raw, dict) else None
    if isinstance(dns, dict):
        queries = dns.get("queries") or []
        if isinstance(queries, list) and queries and isinstance(queries[0], dict):
            if _s(queries[0].get("rrname")):
                return _s(queries[0].get("rrname"))
        if _s(dns.get("rrname") or dns.get("query")):
            return _s(dns.get("rrname") or dns.get("query"))

    http = raw.get("http") if isinstance(raw, dict) else None
    if isinstance(http, dict) and _s(http.get("hostname") or http.get("url")):
        return _s(http.get("hostname") or http.get("url"))

    tls = raw.get("tls") if isinstance(raw, dict) else None
    if isinstance(tls, dict) and _s(tls.get("sni")):
        return _s(tls.get("sni"))

    return ""


def _classify_wazuh(rule_name: str, groups: List[str]) -> str:
    text = _s(rule_name).lower()
    groups_l = {str(x).lower() for x in groups}

    if "rootcheck" in text or "rootcheck" in groups_l:
        return "rootcheck"
    if "authentication failure" in text or "failed password" in text or "invalid user" in text:
        return "auth_failure"
    if "promiscuous" in text or "sniffing" in text:
        return "network_sniffing"
    if "systemd" in text or "service exited" in text:
        return "service_failure"
    if "apparmor" in text or "selinux" in text:
        return "access_control_denied"
    if "syscheck" in groups_l or "integrity" in text:
        return "file_integrity"
    return "host_event"


def stable_event_id(canonical: Dict[str, Any]) -> str:
    parts = [
        canonical.get("source"),
        canonical.get("timestamp"),
        _nested(canonical, "asset", "name"),
        _nested(canonical, "asset", "agent_id"),
        _nested(canonical, "network", "src_ip"),
        _nested(canonical, "network", "dst_ip"),
        _nested(canonical, "rule", "name"),
        _nested(canonical, "event", "type"),
    ]
    blob = "|".join(_s(x).lower() for x in parts)
    return hashlib.sha256(blob.encode("utf-8", errors="ignore")).hexdigest()[:32]


def _base_event(source: str, event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema_version": "sxdr.event.v1",
        "event_id": "",
        "source": source,
        "timestamp": _pick_time(event),
        "ingested_at": _now_iso(),
        "asset": {
            "id": "",
            "name": "",
            "agent_id": "",
            "ip": "",
            "type": "unknown",
            "confidence": 0,
        },
        "network": {
            "src_ip": "",
            "dst_ip": "",
            "src_port": None,
            "dst_port": None,
            "proto": "",
            "domain": "",
        },
        "rule": {
            "id": "",
            "name": "",
            "category": "",
            "level": 0,
            "severity": 0,
            "groups": [],
        },
        "event": {
            "type": "unknown",
            "kind": "context",
            "summary": "",
        },
        "signal": {
            "is_signal": False,
            "score": 0,
            "noise_score": 0,
            "reason": "",
            "disposition": "noisy_context",
        },
        "mitre": [],
        "raw_ref": {},
        "raw": event.get("raw") if isinstance(event.get("raw"), dict) else event,
    }


def canonicalize_wazuh(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = _raw(event)
    c = _base_event("wazuh", event)

    raw_agent = raw.get("agent") if isinstance(raw, dict) else None
    agent_name = ""
    agent_id = ""
    agent_ip = ""
    if isinstance(raw_agent, dict):
        agent_name = _s(raw_agent.get("name") or raw_agent.get("id"))
        agent_id = _s(raw_agent.get("id"))
        agent_ip = _s(raw_agent.get("ip"))

    agent_name = agent_name or _s(event.get("agent") or event.get("asset") or event.get("hostname"))
    agent_id = agent_id or _s(event.get("agent_id"))
    src_ip = _s(event.get("src_ip") or event.get("srcip") or _nested(raw, "data", "srcip") or raw.get("srcip") if isinstance(raw, dict) else "")

    rule_name = _wazuh_rule_name(event)
    groups = _rule_groups(event)
    level = _n(event.get("severity"), _n(_nested(raw, "rule", "level"), 0))
    rule_id = _s(_nested(raw, "rule", "id"))

    c["asset"].update({
        "id": agent_id or agent_name,
        "name": agent_name,
        "agent_id": agent_id,
        "ip": agent_ip or src_ip,
        "type": "endpoint",
        "confidence": 80 if agent_name or agent_id else 30,
    })
    c["network"].update({
        "src_ip": src_ip,
        "dst_ip": _s(event.get("dest_ip") or event.get("dst_ip") or _nested(raw, "data", "dstip") or raw.get("dstip") if isinstance(raw, dict) else ""),
    })
    c["rule"].update({
        "id": rule_id,
        "name": rule_name,
        "category": _s(event.get("category_ar") or _nested(raw, "rule", "groups", 0)),
        "level": level,
        "severity": level,
        "groups": groups,
    })

    event_type = _classify_wazuh(rule_name, groups)
    sig = evaluate_wazuh_signal(rule_name, level, groups)
    c["event"].update({
        "type": event_type,
        "kind": "signal" if sig.get("is_signal") else "context",
        "summary": rule_name,
    })
    c["signal"] = sig
    c["event_id"] = stable_event_id(c)
    return c


def canonicalize_suricata(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = _raw(event)
    c = _base_event("suricata", event)

    event_type = _s(event.get("event_type") or raw.get("event_type") if isinstance(raw, dict) else "unknown", "unknown").lower()
    rule_name = _suricata_rule_name(event)
    severity = _n(event.get("severity"), 0)
    alert = raw.get("alert") if isinstance(raw, dict) else None
    domain = _extract_domain(raw, event)

    src_ip = _s(event.get("src_ip") or raw.get("src_ip") or event.get("source_ip") if isinstance(raw, dict) else "")
    dst_ip = _s(event.get("dest_ip") or raw.get("dest_ip") or event.get("destination_ip") if isinstance(raw, dict) else "")
    asset_name = _s(event.get("agent") or event.get("asset") or event.get("host"))
    if not asset_name:
        asset_name = src_ip or dst_ip or "network-observed"

    c["asset"].update({
        "id": asset_name,
        "name": asset_name,
        "agent_id": "",
        "ip": src_ip or dst_ip,
        "type": "network",
        "confidence": 50 if asset_name != "network-observed" else 20,
    })
    c["network"].update({
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": raw.get("src_port") if isinstance(raw, dict) else event.get("src_port"),
        "dst_port": raw.get("dest_port") if isinstance(raw, dict) else event.get("dest_port"),
        "proto": _s(event.get("proto") or raw.get("proto") if isinstance(raw, dict) else ""),
        "domain": domain,
    })
    c["rule"].update({
        "id": _s(alert.get("signature_id") if isinstance(alert, dict) else ""),
        "name": rule_name,
        "category": _s(alert.get("category") if isinstance(alert, dict) else event.get("category_ar")),
        "level": severity,
        "severity": severity,
        "groups": [],
    })

    host_text = " ".join(x for x in [domain, rule_name, src_ip, dst_ip] if x)
    sig = evaluate_suricata_signal(event_type, rule_name, severity, host_text)
    c["event"].update({
        "type": event_type,
        "kind": "signal" if sig.get("is_signal") else "telemetry",
        "summary": rule_name,
    })
    c["signal"] = sig
    c["event_id"] = stable_event_id(c)
    return c


def canonicalize_event(event: Dict[str, Any], source_hint: str | None = None) -> Dict[str, Any]:
    source = _s(source_hint or event.get("source"), "").lower()
    if source == "suricata" or _s(event.get("event_type")).lower() in {"alert", "dns", "http", "tls", "flow"}:
        return canonicalize_suricata(event)
    return canonicalize_wazuh(event)
