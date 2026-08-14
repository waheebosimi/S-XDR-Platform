"""Suricata collector.

Reads EVE JSON log lines incrementally using a file byte offset stored in Redis.

Noise-control goals:
- Prefer security-meaningful event types.
- Keep alerts first-class.
- Avoid treating every network record as a medium-severity threat.
- Keep dns/http/tls as context unless they become part of stronger correlation elsewhere.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Tuple

logger = logging.getLogger("sxdr.suricata")

# الأنواع التي نسمح بدخولها إلى المعالجة الافتراضية
ALLOWED_EVENT_TYPES = {"alert", "dns", "http", "tls"}

# أنواع لا نريدها في pipeline الحالية لأنها تسبب تضخمًا عاليًا وضجيجًا
DROPPED_EVENT_TYPES = {"flow", "stats"}


def read_new_events(eve_path: str, last_pos: int, max_lines: int = 500) -> Tuple[List[Dict[str, Any]], int]:
    events: List[Dict[str, Any]] = []
    pos = last_pos

    try:
        with open(eve_path, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(last_pos)
            for _ in range(max_lines):
                line = f.readline()
                if not line:
                    break

                pos = f.tell()
                line = line.strip()
                if not line:
                    continue

                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                event_type = str(obj.get("event_type") or "").strip().lower()

                if event_type in DROPPED_EVENT_TYPES:
                    continue

                if event_type and event_type not in ALLOWED_EVENT_TYPES:
                    continue

                events.append(obj)

    except FileNotFoundError:
        logger.warning("Suricata eve.json not found: %s", eve_path)
        return [], last_pos
    except Exception as e:
        logger.exception("Failed reading Suricata eve log: %s", e)
        return [], last_pos

    return events, pos


def _safe_int(value: Any, default: int | None = None) -> int | None:
    try:
        if value is None:
            return default
        if isinstance(value, int):
            return value
        text = str(value).strip()
        if text.isdigit():
            return int(text)
        return default
    except Exception:
        return default


def _derive_alert_name(event: Dict[str, Any], event_type: str) -> str:
    alert = event.get("alert")
    if isinstance(alert, dict):
        return (
            alert.get("signature")
            or alert.get("category")
            or alert.get("action")
            or "Suricata Alert"
        )

    if event_type == "dns":
        dns = event.get("dns") or {}
        queries = dns.get("queries") or []
        if queries and isinstance(queries, list):
            first = queries[0] or {}
            rrname = first.get("rrname")
            if rrname:
                return f"DNS query: {rrname}"
        query = dns.get("rrname") or dns.get("query")
        if query:
            return f"DNS query: {query}"
        return "DNS event"

    if event_type == "http":
        http = event.get("http") or {}
        host = http.get("hostname")
        if host:
            return f"HTTP request: {host}"
        return "HTTP event"

    if event_type == "tls":
        tls = event.get("tls") or {}
        sni = tls.get("sni")
        if sni:
            return f"TLS session: {sni}"
        return "TLS event"

    return "Suricata Event"


def _derive_title_ar(event: Dict[str, Any], event_type: str) -> str:
    if event_type == "alert":
        return "تنبيه شبكي من Suricata"
    if event_type == "dns":
        return "حدث DNS"
    if event_type == "http":
        return "حدث HTTP"
    if event_type == "tls":
        return "حدث TLS"
    return "حدث شبكي"


def _derive_category_ar(event_type: str) -> str:
    if event_type == "alert":
        return "تنبيه أمني شبكي"
    if event_type == "dns":
        return "سياق DNS"
    if event_type == "http":
        return "سياق HTTP"
    if event_type == "tls":
        return "سياق TLS"
    return "سياق شبكي"


def _derive_severity(event: Dict[str, Any], event_type: str) -> int:
    if event_type == "alert" and isinstance(event.get("alert"), dict):
        sev = _safe_int(event["alert"].get("severity"))
        if sev is not None:
            return sev
        return 6

    # هذه تبقى فقط للسياق
    if event_type in {"dns", "http", "tls"}:
        return 1

    return 0


def _derive_host(event: Dict[str, Any], event_type: str) -> str | None:
    if event_type == "dns":
        dns = event.get("dns") or {}
        return dns.get("rrname") or dns.get("query")

    if event_type == "http":
        http = event.get("http") or {}
        return http.get("hostname") or http.get("url")

    if event_type == "tls":
        tls = event.get("tls") or {}
        return tls.get("sni")

    return (
        event.get("host")
        or event.get("hostname")
        or None
    )


def _is_correlatable(event_type: str) -> bool:
    # فقط alert تدخل الترابط الحقيقي مباشرة
    return event_type == "alert"


def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    ts = event.get("timestamp") or event.get("event_timestamp") or ""
    event_type = str(event.get("event_type") or "unknown").lower()

    src_ip = event.get("src_ip") or event.get("source_ip")
    dst_ip = event.get("dest_ip") or event.get("destination_ip")
    proto = event.get("proto")
    app_proto = event.get("app_proto")

    alert_name = _derive_alert_name(event, event_type)
    severity = _derive_severity(event, event_type)
    host = _derive_host(event, event_type)

    return {
        "type": "network",
        "source": "suricata",
        "timestamp": ts,
        "event_timestamp": ts,
        "ingested_at": ts,
        "event_type": event_type,
        "src_ip": src_ip,
        "dest_ip": dst_ip,
        "proto": proto,
        "app_proto": app_proto,
        "host": host,
        "alert": alert_name,
        "title_ar": _derive_title_ar(event, event_type),
        "category_ar": _derive_category_ar(event_type),
        "severity": severity,
        "signal_strength": "detection" if event_type == "alert" else "telemetry",
        "correlatable": _is_correlatable(event_type),
        "raw": event,
    }