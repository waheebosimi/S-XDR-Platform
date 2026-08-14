from __future__ import annotations

from typing import Any, Dict


def _s(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _nested(obj: Dict[str, Any], *path: str) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def to_legacy_event(c: Dict[str, Any]) -> Dict[str, Any]:
    """Return the flat event contract expected by the current pipeline.

    This is the safety valve for Phase 1. All old code continues to receive
    source/agent/rule/severity/src_ip/dest_ip/raw while future code can read
    the nested canonical object.
    """

    raw = c.get("raw") if isinstance(c.get("raw"), dict) else {}
    rule_name = _s(_nested(c, "rule", "name"), "Unknown")
    source = _s(c.get("source"), "unknown")
    event_type = _s(_nested(c, "event", "type"), "unknown")
    timestamp = _s(c.get("timestamp"))
    agent = _s(_nested(c, "asset", "name"))
    src_ip = _s(_nested(c, "network", "src_ip"))
    dst_ip = _s(_nested(c, "network", "dst_ip"))
    signal = c.get("signal") if isinstance(c.get("signal"), dict) else {}

    return {
        "schema_version": c.get("schema_version", "sxdr.event.v1"),
        "canonical_event_id": c.get("event_id"),
        "source": source,
        "type": "network" if source == "suricata" else "endpoint",
        "timestamp": timestamp,
        "event_timestamp": timestamp,
        "ingested_at": c.get("ingested_at") or timestamp,
        "agent": agent,
        "asset": agent,
        "agent_id": _s(_nested(c, "asset", "agent_id")),
        "src_ip": src_ip,
        "dest_ip": dst_ip,
        "src_port": _nested(c, "network", "src_port"),
        "dest_port": _nested(c, "network", "dst_port"),
        "proto": _s(_nested(c, "network", "proto")),
        "host": _s(_nested(c, "network", "domain")),
        "event_type": event_type,
        "rule": rule_name,
        "alert": rule_name,
        "severity": _nested(c, "rule", "severity") or 0,
        "groups": _nested(c, "rule", "groups") or [],
        "title_ar": raw.get("title_ar") or c.get("title_ar") or rule_name,
        "category_ar": raw.get("category_ar") or _nested(c, "rule", "category") or "تنبيه أمني",
        "sxdr_signal": bool(signal.get("is_signal")),
        "signal_score": signal.get("score", 0),
        "noise_score": signal.get("noise_score", 0),
        "signal_reason": signal.get("reason", ""),
        "disposition": signal.get("disposition", "signal" if signal.get("is_signal") else "noisy_context"),
        "noise_control": {
            "accepted": bool(signal.get("is_signal")),
            "reason": signal.get("reason", ""),
            "score": signal.get("score", 0),
            "noise_score": signal.get("noise_score", 0),
            "canonical": True,
        },
        "raw": raw,
        "canonical": c,
    }
