from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

try:
    from app.detection.dictionary import detection_view, translate_title
except Exception:  # pragma: no cover
    detection_view = None
    translate_title = None

try:
    from app.identity.resolver import build_asset_index, resolve_target
except Exception:  # pragma: no cover
    build_asset_index = None
    resolve_target = None


def _history_dir() -> Path:
    return Path(os.getenv("SXDR_ALERT_HISTORY_DIR", "/app/data/alert_history"))


def _safe_str(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _safe_int(value: Any, fallback: int = 0) -> int:
    try:
        if value is None or value == "":
            return fallback
        return int(float(value))
    except Exception:
        return fallback


def _raw(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("raw")
    return raw if isinstance(raw, dict) else {}


def _nested(obj: Dict[str, Any], *path: str) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _pick_time(event: Dict[str, Any]) -> str:
    for key in ("event_timestamp", "timestamp", "@timestamp", "ingested_at", "last_seen", "created_at"):
        value = event.get(key)
        if value:
            return str(value)
    raw = _raw(event)
    for key in ("@timestamp", "timestamp"):
        value = raw.get(key)
        if value:
            return str(value)
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _source(event: Dict[str, Any]) -> str:
    src = _safe_str(event.get("source"), "").lower()
    if src in {"wazuh", "suricata"}:
        return src
    et = _safe_str(event.get("event_type") or _raw(event).get("event_type"), "").lower()
    if et in {"alert", "dns", "http", "tls", "flow", "stats", "netflow", "fileinfo"}:
        return "suricata"
    return "wazuh"


def _event_type(event: Dict[str, Any]) -> str:
    return _safe_str(event.get("event_type") or _raw(event).get("event_type"), "event").lower()


def _suricata_signature(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    alert = raw.get("alert") if isinstance(raw, dict) else None
    if isinstance(alert, dict):
        text = _safe_str(alert.get("signature") or alert.get("category"), "")
        if text:
            return text
    return _safe_str(event.get("signature"), "")


def _agent(event: Dict[str, Any]) -> str:
    raw_agent = _raw(event).get("agent")
    if isinstance(raw_agent, dict):
        text = _safe_str(raw_agent.get("name") or raw_agent.get("id"), "")
        if text:
            return text
    for value in (event.get("agent"), event.get("target_value"), event.get("hostname"), event.get("host")):
        text = _safe_str(value, "")
        if text:
            return text
    return ""


def _agent_id(event: Dict[str, Any]) -> str:
    raw_agent = _raw(event).get("agent")
    if isinstance(raw_agent, dict):
        return _safe_str(raw_agent.get("id"), "")
    return _safe_str(event.get("agent_id"), "")


def _src_ip(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    for value in (event.get("src_ip"), event.get("srcip"), event.get("source_ip"), raw.get("src_ip"), raw.get("srcip"), _nested(raw, "data", "srcip")):
        text = _safe_str(value, "")
        if text:
            return text
    return ""


def _dst_ip(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    for value in (event.get("dest_ip"), event.get("dst_ip"), event.get("dstip"), event.get("destination_ip"), raw.get("dest_ip"), raw.get("dst_ip"), raw.get("dstip"), _nested(raw, "data", "dstip")):
        text = _safe_str(value, "")
        if text:
            return text
    return ""


def _rule(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    alert = raw.get("alert")
    dns = raw.get("dns")
    dns_rule = ""
    if isinstance(dns, dict):
        queries = dns.get("queries") or []
        if queries and isinstance(queries[0], dict):
            dns_rule = f"DNS query: {queries[0].get('rrname') or ''}".strip()
    for value in (
        event.get("rule"),
        event.get("alert"),
        event.get("title_ar"),
        _nested(raw, "rule", "description"),
        alert.get("signature") if isinstance(alert, dict) else None,
        dns_rule,
        raw.get("event_type"),
        event.get("event_type"),
    ):
        text = _safe_str(value, "")
        if text:
            return text
    return "حدث أمني"


def _record_class(src: str, et: str, severity: int) -> str:
    if src == "suricata":
        if et == "alert":
            return "security_alert"
        return "network_telemetry"
    if severity >= 4:
        return "host_alert"
    return "host_event"


def _telemetry_detection(et: str, rule: str) -> Dict[str, Any]:
    if et == "dns":
        return {
            "title_ar": "حدث DNS",
            "category_ar": "نشاط شبكة",
            "explanation_ar": "حدث DNS من Suricata يستخدم للسياق والتحقيق، وليس تنبيهًا أمنيًا بحد ذاته.",
            "recommended_action_ar": "استخدمه كسياق عند وجود تنبيه أمني أو قضية مرتبطة، ولا تصعّده وحده إلا إذا ظهر نطاق مشبوه أو تكرار غير طبيعي.",
            "evidence_type": "network",
        }
    if et == "http":
        return {
            "title_ar": "نشاط HTTP",
            "category_ar": "نشاط ويب",
            "explanation_ar": "حركة HTTP مسجلة من Suricata لأغراض السياق والتحليل.",
            "recommended_action_ar": "راجع الوجهة والمضيف ووجود ارتباط بقضية أو تنبيه أمني.",
            "evidence_type": "network",
        }
    if et == "tls":
        return {
            "title_ar": "نشاط TLS",
            "category_ar": "نشاط مشفر",
            "explanation_ar": "حركة TLS مسجلة من Suricata للسياق والتحليل.",
            "recommended_action_ar": "راجع SNI أو الشهادة عند وجود ارتباط بتنبيه أمني.",
            "evidence_type": "network",
        }
    if et in {"flow", "netflow"}:
        return {
            "title_ar": "تدفق شبكة",
            "category_ar": "Telemetry",
            "explanation_ar": "تدفق شبكة يستخدم لفهم الاتجاه والحجم، وليس تنبيهًا أمنيًا مستقلًا.",
            "recommended_action_ar": "استخدمه لدعم التحقيقات المرتبطة بالأصول أو القضايا.",
            "evidence_type": "network",
        }
    return {
        "title_ar": "حدث شبكة",
        "category_ar": "سياق شبكة",
        "explanation_ar": "حدث شبكة سياقي من Suricata.",
        "recommended_action_ar": "راجعه عند ارتباطه بتنبيه أو قضية.",
        "evidence_type": "network",
    }


def _title(event: Dict[str, Any], src: str, et: str) -> str:
    if src == "suricata" and et != "alert":
        return _telemetry_detection(et, _rule(event)).get("title_ar", "حدث شبكة")
    if translate_title:
        try:
            return _safe_str(translate_title(event, src, et), "حدث أمني")
        except Exception:
            pass
    return _safe_str(event.get("title_ar") or _rule(event), "حدث أمني")


def _detection(event: Dict[str, Any], src: str, et: str) -> Dict[str, Any]:
    if src == "suricata" and et != "alert":
        return _telemetry_detection(et, _rule(event))
    if detection_view:
        try:
            view = detection_view(event, src, et)
            if isinstance(view, dict):
                return view
        except Exception:
            pass
    return {"title_ar": _title(event, src, et), "category_ar": event.get("category_ar") or "تنبيه أمني"}


def _fingerprint(record: Dict[str, Any]) -> str:
    raw_id = _safe_str(_nested(record.get("raw") or {}, "id"), "")
    parts = [
        raw_id,
        record.get("source"),
        record.get("event_type"),
        record.get("timestamp"),
        record.get("agent"),
        record.get("src_ip"),
        record.get("dest_ip"),
        record.get("rule"),
        str(record.get("severity")),
    ]
    blob = "|".join(_safe_str(x, "") for x in parts)
    return hashlib.sha1(blob.encode("utf-8", errors="ignore")).hexdigest()[:20]


def _asset_index_for(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not build_asset_index:
        return {}
    try:
        wazuh_events = [e for e in events if _source(e) == "wazuh"]
        suricata_events = [e for e in events if _source(e) == "suricata"]
        return build_asset_index(wazuh_events, suricata_events)
    except Exception:
        try:
            return build_asset_index([], [])
        except Exception:
            return {}


def _resolved_asset(event: Dict[str, Any], asset_index: Dict[str, Any], fallback: str) -> str:
    if resolve_target and asset_index:
        try:
            resolved = _safe_str(resolve_target(event, asset_index), "")
            if resolved and resolved != "unknown-target":
                return resolved
        except Exception:
            pass
    return fallback


def normalize_record(event: Dict[str, Any], asset_index: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    src = _source(event)
    et = _event_type(event)
    detection = _detection(event, src, et)
    ts = _pick_time(event)
    agent = _agent(event)
    src_ip = _src_ip(event)
    dst_ip = _dst_ip(event)
    rule = _rule(event)
    severity = _safe_int(event.get("severity") or _nested(_raw(event), "rule", "level"), 0)
    record_class = _record_class(src, et, severity)
    title = _safe_str(detection.get("title_ar") or _title(event, src, et), "حدث أمني")

    raw_asset = agent
    if src == "suricata":
        raw_asset = dst_ip or src_ip or agent or "unknown-target"
    elif not raw_asset:
        raw_asset = src_ip or dst_ip or "unknown-target"

    asset_idx = asset_index or {}
    asset = _resolved_asset({**event, "source": src, "event_type": et, "src_ip": src_ip, "dest_ip": dst_ip, "agent": agent}, asset_idx, raw_asset)

    record = {
        "id": "",
        "source": src,
        "event_type": et,
        "record_class": record_class,
        "is_security_alert": record_class in {"security_alert", "host_alert"},
        "type": event.get("type") or ("network" if src == "suricata" else "endpoint"),
        "timestamp": ts,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "agent": agent,
        "agent_id": _agent_id(event),
        "asset": asset,
        "raw_asset": raw_asset,
        "src_ip": src_ip,
        "dest_ip": dst_ip,
        "host": event.get("host") or event.get("hostname") or "",
        "rule": rule,
        "title_ar": title,
        "category_ar": detection.get("category_ar") or event.get("category_ar") or ("نشاط شبكة" if record_class == "network_telemetry" else "تنبيه أمني"),
        "explanation_ar": detection.get("explanation_ar") or "",
        "recommended_action_ar": detection.get("recommended_action_ar") or "",
        "evidence_type": detection.get("evidence_type") or ("network" if src == "suricata" else "host"),
        "severity": severity,
        "raw": event.get("raw") if isinstance(event.get("raw"), dict) else event,
    }
    record["id"] = _fingerprint(record)

    # Phase 1.2: Preserve CanonicalEvent shadow metadata.
    # Keep this AFTER fingerprinting so old dedup/event identity remains stable.
    canonical = event.get("canonical") if isinstance(event.get("canonical"), dict) else {}
    if canonical:
        canonical_compact = dict(canonical)
        # Avoid writing the raw payload twice. The normalized record already stores raw.
        canonical_compact.pop("raw", None)
    else:
        canonical_compact = {}

    record["canonical_event_id"] = (
        event.get("canonical_event_id")
        or canonical_compact.get("event_id")
        or ""
    )
    record["canonical"] = canonical_compact
    record["sxdr_signal"] = bool(event.get("sxdr_signal", False))
    record["signal_score"] = event.get("signal_score", record.get("signal_score", 0))
    record["noise_score"] = event.get("noise_score", record.get("noise_score", 0))
    record["signal_reason"] = event.get("signal_reason", record.get("signal_reason", ""))

    # Root ingest guarantee: Suricata EVE alert/signature is stored as a signal
    # in history before operations projection reads it. Routine DNS/HTTP/TLS
    # remains telemetry because this branch only accepts alert/signature.
    if src == "suricata" and (et == "alert" or _suricata_signature(event)):
        record["sxdr_signal"] = True
        record["signal_score"] = max(_safe_int(record.get("signal_score"), 0), 70)
        record["noise_score"] = min(_safe_int(record.get("noise_score"), 0), 10)
        record["signal_reason"] = record.get("signal_reason") or "suricata alert/signature"
        record["record_class"] = "security_alert"
        record["is_security_alert"] = True

    # Phase 2.0: preserve policy/risk/explanation fields.
    record["policy_version"] = event.get("policy_version", record.get("policy_version", ""))
    record["classification"] = event.get("classification", record.get("classification", ""))
    record["risk_score"] = event.get("risk_score", record.get("risk_score", 0))
    record["risk_level"] = event.get("risk_level", record.get("risk_level", ""))
    record["risk_factors"] = event.get("risk_factors", record.get("risk_factors", []))
    record["policy_decision"] = event.get("policy_decision", record.get("policy_decision", ""))
    record["explanation_ar"] = event.get("explanation_ar", record.get("explanation_ar", ""))

    return record


class AlertHistoryStore:
    def __init__(self, base_dir: Optional[str | Path] = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else _history_dir()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, dt: Optional[datetime] = None) -> Path:
        dt = dt or datetime.now(timezone.utc)
        return self.base_dir / f"alerts-{dt.strftime('%Y-%m-%d')}.jsonl"

    def append_many(self, events: Iterable[Dict[str, Any]]) -> int:
        event_list = [e for e in events if isinstance(e, dict)]
        asset_index = _asset_index_for(event_list)
        by_path: Dict[Path, List[Dict[str, Any]]] = {}
        seen: set[str] = set()
        for event in event_list:
            record = normalize_record(event, asset_index)
            rid = _safe_str(record.get("id"), "")
            if not rid or rid in seen:
                continue
            seen.add(rid)
            dt = _parse_time(record.get("timestamp")) or datetime.now(timezone.utc)
            by_path.setdefault(self._path_for(dt), []).append(record)

        written = 0
        for path, records in by_path.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                for record in records:
                    f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
                    written += 1
        return written

    def _iter_paths(self, start: Optional[datetime], end: Optional[datetime]) -> List[Path]:
        if not start and not end:
            paths = sorted(self.base_dir.glob("alerts-*.jsonl"))
            return paths[-14:]
        start = start or (datetime.now(timezone.utc) - timedelta(days=14))
        end = end or datetime.now(timezone.utc)
        cur = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
        last = datetime(end.year, end.month, end.day, tzinfo=timezone.utc)
        out: List[Path] = []
        while cur <= last:
            p = self._path_for(cur)
            if p.exists():
                out.append(p)
            cur += timedelta(days=1)
        return out

    def _load_records(self, start_dt: Optional[datetime], end_dt: Optional[datetime]) -> tuple[List[Dict[str, Any]], int]:
        records: List[Dict[str, Any]] = []
        scanned = 0
        for path in self._iter_paths(start_dt, end_dt):
            try:
                with path.open("r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        scanned += 1
                        dt = _parse_time(rec.get("timestamp"))
                        if start_dt and dt and dt < start_dt:
                            continue
                        if end_dt and dt and dt > end_dt:
                            continue
                        records.append(rec)
            except Exception:
                continue
        return records, scanned

    def query(
        self,
        *,
        start: Optional[str] = None,
        end: Optional[str] = None,
        asset: str = "",
        source: str = "all",
        event_type: str = "all",
        record_class: str = "all",
        include_telemetry: bool = False,
        severity_gte: int = 0,
        q: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        start_dt = _parse_time(start) if start else None
        end_dt = _parse_time(end) if end else None
        q_low = q.lower().strip()
        asset_low = asset.lower().strip()
        source_low = source.lower().strip()
        et_low = event_type.lower().strip()
        class_low = record_class.lower().strip()

        raw_records, scanned = self._load_records(start_dt, end_dt)
        asset_index = _asset_index_for(raw_records)
        matched: List[Dict[str, Any]] = []
        for rec in raw_records:
            # Resolve old records too, without rewriting history.
            raw_asset = _safe_str(rec.get("asset"), "")
            resolved = _resolved_asset(rec, asset_index, raw_asset)
            if resolved and resolved != raw_asset:
                rec = {**rec, "raw_asset": raw_asset, "asset": resolved}

            if not include_telemetry and rec.get("record_class") == "network_telemetry":
                continue
            if source_low and source_low != "all" and str(rec.get("source") or "").lower() != source_low:
                continue
            if et_low and et_low != "all" and str(rec.get("event_type") or "").lower() != et_low:
                continue
            if class_low and class_low != "all" and str(rec.get("record_class") or "").lower() != class_low:
                continue
            if severity_gte and _safe_int(rec.get("severity"), 0) < severity_gte:
                continue
            if asset_low:
                blob = " ".join(_safe_str(rec.get(k), "") for k in ("asset", "raw_asset", "agent", "src_ip", "dest_ip", "host")).lower()
                if asset_low not in blob:
                    continue
            if q_low:
                blob = json.dumps({k: rec.get(k) for k in ("title_ar", "rule", "category_ar", "asset", "raw_asset", "agent", "src_ip", "dest_ip", "record_class")}, ensure_ascii=False).lower()
                if q_low not in blob:
                    continue
            matched.append(rec)

        matched.sort(key=lambda x: _safe_str(x.get("timestamp"), ""), reverse=True)
        page = matched[offset: offset + limit]
        return {"items": page, "total": len(matched), "scanned": scanned, "limit": limit, "offset": offset, "include_telemetry": include_telemetry}

    def summary(self, days: int = 7) -> Dict[str, Any]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=max(1, min(days, 90)))
        all_data = self.query(start=start.isoformat(), end=end.isoformat(), include_telemetry=True, limit=10000)
        alert_data = self.query(start=start.isoformat(), end=end.isoformat(), include_telemetry=False, limit=10000)
        items = all_data.get("items") or []
        alert_items = alert_data.get("items") or []
        source_counts: Dict[str, int] = {}
        severity_counts: Dict[str, int] = {}
        asset_counts: Dict[str, int] = {}
        class_counts: Dict[str, int] = {}
        for rec in items:
            source_counts[str(rec.get("source") or "unknown")] = source_counts.get(str(rec.get("source") or "unknown"), 0) + 1
            cls = str(rec.get("record_class") or "unknown")
            class_counts[cls] = class_counts.get(cls, 0) + 1
        for rec in alert_items:
            sev = str(rec.get("severity") or 0)
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            asset = str(rec.get("asset") or rec.get("agent") or "unknown")
            asset_counts[asset] = asset_counts.get(asset, 0) + 1
        return {
            "days": days,
            "total": all_data.get("total", 0),
            "alert_total": alert_data.get("total", 0),
            "telemetry_total": class_counts.get("network_telemetry", 0),
            "source_counts": source_counts,
            "record_class_counts": class_counts,
            "severity_counts": severity_counts,
            "top_assets": [{"asset": k, "events": v} for k, v in sorted(asset_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]],
        }
