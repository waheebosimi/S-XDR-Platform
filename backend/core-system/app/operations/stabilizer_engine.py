
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from app.operations import canonical_engine as ce
except Exception:
    ce = None  # type: ignore

DATA_DIRS = [Path(os.getenv("SXDR_DATA_DIR", "/app/data")), Path("data")]
INDEX_FILE = "operations_standard_index.json"
STATE_FILE = "operations_response_state.json"
AUDIT_FILE = "operations_response_audit.jsonl"
PROOF_FILE = "response_execution_proofs.jsonl"
_MEMORY_CACHE: Dict[str, Tuple[float, Any]] = {}
_RULES_CACHE: Dict[str, Any] = {"fingerprint": "", "rules": []}
_PROJECTION_EVENT_CACHE: Dict[str, float] = {}
_LAST_GOOD_INDEX: Dict[str, Dict[str, Any]] = {}
_INDEX_FILE_CACHE: Dict[str, Any] = {"key": "", "data": None}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def s(v: Any, default: str = "") -> str:
    if v is None or v == "":
        return default
    if isinstance(v, list):
        return ",".join(str(x) for x in v)
    return str(v)


def n(v: Any, default: int = 0) -> int:
    try:
        if v is None or v == "":
            return default
        return int(float(v))
    except Exception:
        return default


def parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    # Wazuh often emits +0000, datetime accepts +00:00 not always +0000 in older versions
    if text.endswith("+0000"):
        text = text[:-5] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def iso_or_empty(value: Any) -> str:
    dt = parse_dt(value)
    return dt.isoformat() if dt else s(value, "")


def period_days(period: str = "7d") -> int:
    p = s(period, "7d").lower()
    if p in {"24h", "1d", "day"}:
        return 1
    if p in {"30d", "month"}:
        return 30
    if p in {"365d", "1y", "year"}:
        return 365
    return 7


def data_path(filename: str) -> Path:
    for base in DATA_DIRS:
        try:
            base.mkdir(parents=True, exist_ok=True)
            return base / filename
        except Exception:
            continue
    return Path(filename)


def alert_history_dirs() -> List[Path]:
    return [
        Path(os.getenv("SXDR_ALERT_HISTORY_DIR", "/app/data/alert_history")),
        Path("/app/data/alert_history"),
        Path("data/alert_history"),
        Path("app/data/alert_history"),
    ]


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        out.append(obj)
                except Exception:
                    continue
    except Exception:
        pass
    return out


def load_history(days: int = 7, limit: int = 75000) -> List[Dict[str, Any]]:
    """
    Load recent alert history for operations index.

    Phase 1.4 root fix:
    Previous behavior scanned alert_history files from oldest to newest and returned
    as soon as the limit was reached. With large historical files this prevented
    the newest records from being included in rebuild-index.

    New behavior:
    - collect eligible files first
    - read newest files first
    - from each file prefer the latest appended records
    - stop only after enough recent records are collected
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, days))
    rows: List[Dict[str, Any]] = []
    seen_files = set()
    files: List[Path] = []

    for base in alert_history_dirs():
        if not base.exists():
            continue
        for fp in sorted(base.glob("alerts-*.jsonl"), reverse=True):
            if fp in seen_files:
                continue
            seen_files.add(fp)
            try:
                day_text = fp.stem.replace("alerts-", "")
                day = datetime.fromisoformat(day_text).replace(tzinfo=timezone.utc)
                if day.date() < cutoff.date():
                    continue
            except Exception:
                pass
            files.append(fp)

    for fp in files:
        if len(rows) >= limit:
            break
        chunk = read_jsonl(fp)
        if not chunk:
            continue

        remaining = max(0, limit - len(rows))
        if len(chunk) > remaining:
            rows.extend(chunk[-remaining:])
        else:
            rows.extend(chunk)

    return rows[-limit:]


def raw_dict(e: Dict[str, Any]) -> Dict[str, Any]:
    raw = e.get("raw")
    return raw if isinstance(raw, dict) else {}


def nested(obj: Dict[str, Any], *path: str) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def pick_first(*values: Any) -> str:
    for value in values:
        text = s(value, "").strip()
        if text:
            return text
    return ""


def _settings_file(name: str) -> Optional[Path]:
    candidates = [
        Path(os.getenv("SXDR_SETTINGS_DIR", "/app/data/settings")) / f"{name}.json",
        Path("/app/data/settings") / f"{name}.json",
        Path("data/settings") / f"{name}.json",
        Path("backend/core-system/data/settings") / f"{name}.json",
    ]
    for fp in candidates:
        if fp.exists():
            return fp
    return None


def _read_setting(name: str) -> Dict[str, Any]:
    fp = _settings_file(name)
    if not fp:
        return {}
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            inner = data.get("settings")
            return inner if isinstance(inner, dict) else data
    except Exception:
        pass
    return {}


def _setting_int(section: str, key: str, default: int) -> int:
    return max(0, n(_read_setting(section).get(key), default))


def _setting_bool(section: str, keys: List[str], default: bool) -> bool:
    settings = _read_setting(section)
    for key in keys:
        if key not in settings:
            continue
        value = settings.get(key)
        if isinstance(value, bool):
            return value
        text = s(value, "").strip().lower()
        if text in {"1", "true", "yes", "on", "enabled"}:
            return True
        if text in {"0", "false", "no", "off", "disabled"}:
            return False
    return default


def _rules_dirs() -> List[Path]:
    return [
        Path(os.getenv("SXDR_RULES_DIR", "/app/data/rules")),
        Path("/app/data/rules"),
        Path("data/rules"),
        Path("backend/core-system/data/rules"),
    ]


def _rule_files() -> List[Path]:
    seen = set()
    out: List[Path] = []
    for base in _rules_dirs():
        if not base.exists():
            continue
        for pattern in ("*.yaml", "*.yml", "*.json"):
            for fp in sorted(base.glob(pattern)):
                key = str(fp.resolve()) if fp.exists() else str(fp)
                if key not in seen:
                    seen.add(key)
                    out.append(fp)
    return out


def _rules_fingerprint() -> str:
    parts = []
    for fp in _rule_files():
        try:
            st = fp.stat()
            parts.append(f"{fp}:{st.st_size}:{st.st_mtime_ns}")
        except Exception:
            continue
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:20]


def _load_rules() -> List[Dict[str, Any]]:
    fingerprint = _rules_fingerprint()
    if _RULES_CACHE.get("fingerprint") == fingerprint:
        return list(_RULES_CACHE.get("rules") or [])

    rows: List[Dict[str, Any]] = []
    for fp in _rule_files():
        try:
            text = fp.read_text(encoding="utf-8")
            if fp.suffix.lower() == ".json":
                data = json.loads(text)
            else:
                import yaml  # type: ignore
                data = yaml.safe_load(text)
            if isinstance(data, dict) and data.get("enabled", True) is not False:
                data["_rule_file"] = str(fp)
                rows.append(data)
        except Exception:
            continue

    _RULES_CACHE["fingerprint"] = fingerprint
    _RULES_CACHE["rules"] = rows
    return rows


def _event_text(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    return " ".join(
        s(x, "")
        for x in [
            e.get("rule.name"), e.get("rule"), e.get("original_rule"), e.get("signature"),
            e.get("title"), e.get("title_ar"), e.get("classification"), e.get("event.type"),
            nested(raw, "alert", "signature"), nested(raw, "rule", "description"),
        ]
    ).lower()


def _event_field_value(e: Dict[str, Any], field: str) -> str:
    raw = raw_dict(e)
    field = s(field).strip()
    mapping = {
        "rule.description": pick_first(e.get("rule.name"), e.get("rule"), e.get("original_rule"), nested(raw, "rule", "description"), nested(raw, "alert", "signature")),
        "rule.id": pick_first(e.get("rule.id"), e.get("rule_id"), nested(raw, "rule", "id"), nested(raw, "alert", "signature_id")),
        "src_ip": pick_first(e.get("source.ip"), src_ip(e)),
        "dest_ip": pick_first(e.get("destination.ip"), dst_ip(e)),
        "agent.name": pick_first(e.get("agent.name"), agent_name(e), e.get("asset.name")),
        "signature": pick_first(e.get("signature"), nested(raw, "alert", "signature"), e.get("rule.name")),
        "classification": pick_first(e.get("classification"), e.get("record_class")),
        "source": event_source(e),
        "asset_is": pick_first(e.get("asset.name"), e.get("asset"), agent_name(e)),
    }
    return s(mapping.get(field, e.get(field)), "")


def _condition_matches(cond: Dict[str, Any], e: Dict[str, Any]) -> bool:
    if not isinstance(cond, dict):
        return False

    source = s(cond.get("source"), "").lower()
    if source and source not in {"any", "both", event_source(e)}:
        return False

    if isinstance(cond.get("contains"), list):
        text = _event_text(e)
        return any(s(x).lower() in text for x in cond.get("contains") or [] if s(x))

    ctype = s(cond.get("type") or cond.get("operator"), "").lower()
    field = s(cond.get("field"), "")
    value = s(cond.get("value"), "")
    actual = _event_field_value(e, field)

    if ctype == "contains":
        return value.lower() in actual.lower()
    if ctype == "equals":
        return actual.lower() == value.lower()
    if ctype == "regex":
        try:
            return re.search(value, actual, re.IGNORECASE) is not None
        except Exception:
            return False
    if ctype == "severity_at_least":
        return n(e.get("severity") or nested(raw_dict(e), "rule", "level") or nested(raw_dict(e), "alert", "severity")) >= n(value)
    if ctype == "source_is":
        return event_source(e) == value.lower()
    if ctype == "asset_is":
        return _event_field_value(e, "asset_is").lower() == value.lower()

    return False


def rules_builder_matches_event(e: Dict[str, Any]) -> List[Dict[str, Any]]:
    matched: List[Dict[str, Any]] = []
    src = event_source(e)
    for rule in _load_rules():
        source = s(rule.get("source"), "any").lower()
        if source not in {"any", "both", src}:
            continue
        conditions = rule.get("conditions") or []
        if not isinstance(conditions, list) or not conditions:
            continue
        condition_rows = [c for c in conditions if isinstance(c, dict)]
        if condition_rows and all(_condition_matches(c, e) for c in condition_rows):
            matched.append({
                "id": s(rule.get("id") or rule.get("name") or rule.get("_rule_file")),
                "name": s(rule.get("name") or rule.get("id") or "rule"),
                "severity": s(rule.get("severity")),
                "category": s(rule.get("category")),
                "risk_delta": n(rule.get("risk_delta")),
                "confidence_delta": n(rule.get("confidence_delta")),
            })
    return matched[:8]


def _has_suricata_signature(e: Dict[str, Any]) -> bool:
    raw = raw_dict(e)
    return bool(
        e.get("signature")
        or nested(raw, "alert", "signature")
        or nested(raw, "alert", "signature_id")
    )


def _watchlist_values() -> set[str]:
    values: set[str] = set()
    candidates = [
        Path(os.getenv("SXDR_GOVERNANCE_DIR", "/app/data/governance")) / "watchlist_registry.json",
        Path("/app/data/governance/watchlist_registry.json"),
        Path("data/governance/watchlist_registry.json"),
        Path("backend/core-system/data/governance/watchlist_registry.json"),
        Path("/app/data/governance/watchlist.json"),
        Path("data/governance/watchlist.json"),
        Path("backend/core-system/data/governance/watchlist.json"),
    ]
    for fp in candidates:
        if not fp.exists():
            continue
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("active") is False:
                continue
            value = s(item.get("value") or item.get("asset") or item.get("ip") or item.get("domain"), "").strip().lower()
            if value:
                values.add(value)
    return values


def _watchlist_matches_event(e: Dict[str, Any]) -> bool:
    values = _watchlist_values()
    if not values:
        return False
    raw = raw_dict(e)
    candidates = {
        s(e.get("source.ip") or src_ip(e)).lower(),
        s(e.get("destination.ip") or dst_ip(e)).lower(),
        s(e.get("asset.name") or e.get("asset") or agent_name(e)).lower(),
        s(nested(raw, "dns", "rrname")).lower(),
    }
    dns = raw.get("dns")
    if isinstance(dns, dict):
        for query in dns.get("queries") or []:
            if isinstance(query, dict):
                candidates.add(s(query.get("rrname")).lower())
    return bool(values.intersection({x for x in candidates if x}))


def _policy_marks_suricata_signal(e: Dict[str, Any]) -> bool:
    classification = s(e.get("classification"), "").lower()
    decision = s(e.get("policy_decision"), "").lower()
    reason = s(e.get("signal_reason") or e.get("explanation_ar"), "").lower()
    if any(x in classification for x in ("suspicious", "malicious", "threat", "security_signal")):
        return True
    if any(x in reason for x in ("suspicious", "malicious", "threat", "ioc", "indicator")):
        return True
    if decision in {"promote", "signal", "security_signal"} and n(e.get("risk_score") or e.get("signal_score")) >= 50:
        return True
    return False


def _is_suricata_telemetry_type(e: Dict[str, Any]) -> bool:
    et = s(e.get("event.type") or e.get("event_type") or raw_dict(e).get("event_type"), "").lower()
    return et in {"dns", "http", "tls", "flow", "netflow"}


def _is_suricata_signal_event(e: Dict[str, Any]) -> bool:
    if event_source(e) != "suricata":
        return False
    et = s(e.get("event.type") or e.get("event_type") or raw_dict(e).get("event_type"), "").lower()
    if et == "alert" or _has_suricata_signature(e):
        return True
    if _is_suricata_telemetry_type(e):
        return bool(e.get("sxdr_rule_matches") or _watchlist_matches_event(e) or _policy_marks_suricata_signal(e))
    return bool(e.get("sxdr_signal") is True or _policy_marks_suricata_signal(e))


def _is_wazuh_signal_event(e: Dict[str, Any]) -> bool:
    if event_source(e) != "wazuh":
        return False
    return bool(e.get("sxdr_signal") is True or e.get("is_security_alert") is True or n(e.get("severity")) >= 7)


def event_source(e: Dict[str, Any]) -> str:
    src = s(e.get("source"), "").lower()
    if src in {"wazuh", "suricata"}:
        return src
    et = s(e.get("event_type") or raw_dict(e).get("event_type"), "").lower()
    if et in {"alert", "dns", "http", "tls", "flow", "stats", "fileinfo", "netflow"}:
        return "suricata"
    return "wazuh"


def event_type(e: Dict[str, Any]) -> str:
    return s(e.get("event_type") or raw_dict(e).get("event_type"), "event").lower()


def rule_name(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    alert = raw.get("alert")
    alert_sig = alert.get("signature") if isinstance(alert, dict) else ""
    dns_query = ""
    dns = raw.get("dns")
    if isinstance(dns, dict):
        queries = dns.get("queries") or []
        if queries and isinstance(queries[0], dict):
            dns_query = "DNS query: " + s(queries[0].get("rrname"), "").strip()
    return pick_first(
        e.get("original_rule"), e.get("rule"), e.get("rule_name"), e.get("signature"),
        alert_sig, dns_query, e.get("title"), e.get("title_ar"), e.get("event_type"), "Unknown"
    )


def title_ar(e: Dict[str, Any], src: Optional[str] = None, et: Optional[str] = None) -> str:
    src = src or event_source(e)
    et = et or event_type(e)
    existing = s(e.get("title_ar") or e.get("arabic_title"), "")
    if existing:
        return existing
    rn = rule_name(e).lower()
    if src == "suricata":
        if et == "dns":
            return "حدث DNS من Suricata"
        if "http" in rn:
            return "تنبيه HTTP من Suricata"
        if "icmp" in rn:
            return "تنبيه ICMP من Suricata"
        if et == "alert":
            return "تنبيه شبكي من Suricata"
        return "حدث شبكة من Suricata"
    if "promiscuous" in rn:
        return "وضع التقاط الشبكة مفعل على الجهاز"
    if "rootcheck" in rn or "rootkit" in rn:
        return "مؤشر شذوذ عميق على الجهاز"
    if "login session opened" in rn:
        return "فتح جلسة دخول على الجهاز"
    if "login session closed" in rn:
        return "إغلاق جلسة دخول على الجهاز"
    if "sudo" in rn:
        return "تنفيذ صلاحيات مرتفعة على الجهاز"
    if "apparmor" in rn and "denied" in rn:
        return "منع صلاحية بواسطة AppArmor"
    return "تنبيه من Wazuh" if src == "wazuh" else rule_name(e)


def src_ip(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    return pick_first(
        e.get("src_ip"), e.get("srcip"), e.get("source_ip"),
        raw.get("src_ip"), raw.get("srcip"), raw.get("source_ip"),
        nested(raw, "flow", "src_ip"), nested(raw, "data", "srcip")
    )


def dst_ip(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    return pick_first(
        e.get("dest_ip"), e.get("dst_ip"), e.get("dstip"), e.get("destination_ip"),
        raw.get("dest_ip"), raw.get("dst_ip"), raw.get("dstip"), raw.get("destination_ip"),
        nested(raw, "flow", "dest_ip"), nested(raw, "data", "dstip")
    )


def agent_id(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    raw_agent = raw.get("agent")
    if isinstance(raw_agent, dict):
        val = s(raw_agent.get("id"), "")
        if val:
            return val
    return pick_first(e.get("agent.id"), e.get("agent_id"))


def agent_name(e: Dict[str, Any]) -> str:
    raw = raw_dict(e)
    raw_agent = raw.get("agent")
    if isinstance(raw_agent, dict):
        val = s(raw_agent.get("name") or raw_agent.get("id"), "")
        if val:
            return val
    return pick_first(e.get("agent.name"), e.get("agent"), e.get("target_value"), e.get("host"), e.get("hostname"), raw.get("hostname"), nested(raw, "host", "hostname"))


def agent_ips(e: Dict[str, Any]) -> List[str]:
    raw = raw_dict(e)
    raw_agent = raw.get("agent")
    values: List[Any] = []
    if isinstance(raw_agent, dict):
        values += [raw_agent.get("ip"), raw_agent.get("ip_address")]
    values += [e.get("agent.ip"), e.get("agent_ip"), e.get("host_ip"), e.get("known_ip"), raw.get("agent_ip"), raw.get("host_ip"), raw.get("ip")]
    out: List[str] = []
    for v in values:
        text = s(v, "").strip()
        if text and text not in out:
            out.append(text)
    return out


def event_ips(e: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for ip in [src_ip(e), dst_ip(e), *agent_ips(e)]:
        text = s(ip, "").strip()
        if text and text not in out:
            out.append(text)
    return out


def flow_value(e: Dict[str, Any], key: str) -> str:
    raw = raw_dict(e)
    flow = raw.get("flow")
    if isinstance(flow, dict):
        return s(flow.get(key), "")
    return ""


def flow_direction(e: Dict[str, Any]) -> str:
    return s(e.get("flow.direction") or e.get("direction") or raw_dict(e).get("direction") or flow_value(e, "direction"), "").lower()


def endpoint_internal_ip(e: Dict[str, Any]) -> str:
    src = src_ip(e)
    dst = dst_ip(e)
    direction = flow_direction(e)
    if direction == "to_client" and ip_kind(dst) == "internal":
        return dst
    if direction == "to_server" and ip_kind(src) == "internal":
        return src
    if ip_kind(src) == "internal" and ip_kind(dst) == "external":
        return src
    if ip_kind(dst) == "internal" and ip_kind(src) == "external":
        return dst
    if event_source(e) == "wazuh":
        for ip in agent_ips(e):
            if ip_kind(ip) == "internal":
                return ip
    return ""


def ip_kind(ip: str) -> str:
    text = s(ip, "").strip()
    if not text:
        return "empty"
    try:
        obj = ipaddress.ip_address(text)
    except Exception:
        return "invalid"
    if obj.is_loopback:
        return "loopback"
    if obj.is_unspecified:
        return "unspecified"
    if obj.is_multicast:
        return "multicast"
    if obj.is_link_local:
        return "link_local"
    if obj.version == 4:
        octets = [int(x) for x in text.split(".")]
        is_rfc1918 = (
            octets[0] == 10
            or (octets[0] == 172 and 16 <= octets[1] <= 31)
            or (octets[0] == 192 and octets[1] == 168)
        )
        if is_rfc1918:
            return "internal"
        if obj.is_reserved:
            return "reserved"
    elif obj.is_private:
        return "internal"
    return "external"


def is_primary_asset_ip(ip: str) -> bool:
    return ip_kind(ip) in {"internal"}  # exclude loopback, link-local, multicast, external


def is_review_ip(ip: str) -> bool:
    return ip_kind(ip) in {"unspecified", "link_local", "multicast"}


def normalized_severity(e: Dict[str, Any]) -> int:
    sev = n(e.get("severity"), 0)
    src = event_source(e)
    et = event_type(e)
    raw = raw_dict(e)
    if src == "suricata":
        if et != "alert" and not _has_suricata_signature(e):
            return min(max(sev, 0), 2)
        alert = raw.get("alert")
        sig_sev = n(alert.get("severity"), 0) if isinstance(alert, dict) else n(e.get("signature_severity"), 0)
        if sig_sev == 1:
            return 9
        if sig_sev == 2:
            return 7
        if sig_sev == 3:
            return 5
        return max(min(sev, 10), 5)
    return max(0, min(sev, 10))


def event_category(e: Dict[str, Any]) -> str:
    src = event_source(e)
    et = event_type(e)
    rn = rule_name(e).lower()
    if src == "suricata":
        if et in {"dns", "http", "tls", "flow", "netflow"}:
            return "network"
        return "network"
    if "login" in rn or "session" in rn or "sudo" in rn:
        return "authentication"
    if "rootcheck" in rn or "rootkit" in rn:
        return "host_integrity"
    if "promiscuous" in rn:
        return "network_interface"
    if "apparmor" in rn:
        return "policy"
    if "systemd" in rn or "service" in rn:
        return "service"
    return "host"


def canonical_record_class(e: Dict[str, Any]) -> str:
    src = event_source(e)
    et = event_type(e)
    rc = s(e.get("record_class") or e.get("type"), "").lower()
    sev = normalized_severity(e)
    if src == "suricata":
        if _is_suricata_signal_event(e):
            return "security_alert"
        return "network_telemetry" if et in {"dns", "http", "tls", "flow", "netflow"} and sev <= 2 else "security_alert"
    if src == "wazuh":
        # Critical stabilizer: endpoint and host_alert are the same evidence tier for the same Wazuh rule.
        return "host_alert" if sev >= 4 or rc in {"endpoint", "host_alert"} else "host_event"
    return rc or "unknown"


def event_time(e: Dict[str, Any]) -> str:
    return pick_first(e.get("timestamp"), e.get("@timestamp"), e.get("event_timestamp"), e.get("created_at"), e.get("ingested_at"), e.get("last_seen"))


def map_mitre(e: Dict[str, Any]) -> List[Dict[str, str]]:
    rn = rule_name(e).lower()
    out: List[Dict[str, str]] = []
    if "promiscuous" in rn or "sniff" in rn:
        out.append({"technique": "T1040", "name": "Network Sniffing", "tactic": "Credential Access / Discovery"})
    if "rootcheck" in rn or "rootkit" in rn:
        out.append({"technique": "T1014", "name": "Rootkit", "tactic": "Defense Evasion"})
    if "sudo" in rn or "root" in rn:
        out.append({"technique": "T1548", "name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation"})
    if "http" in rn or "dns" in rn:
        out.append({"technique": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"})
    return out or [{"technique": "unmapped", "name": "Unmapped", "tactic": "Unmapped"}]


def fingerprint_for(name: str, aid: str = "", hostnames: Optional[List[str]] = None) -> str:
    blob = "|".join([s(name).lower(), s(aid).lower(), ",".join(sorted(hostnames or [])).lower()])
    return hashlib.sha1((blob or "unknown").encode()).hexdigest()[:16]


def build_inventory(rows: List[Dict[str, Any]]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str], List[Dict[str, Any]]]:
    assets: Dict[str, Dict[str, Any]] = {}
    ip_to_asset: Dict[str, str] = {}
    review: Dict[str, Dict[str, Any]] = {}

    def get_asset(name: str, aid: str = "") -> Dict[str, Any]:
        clean = name.strip() or "unknown"
        key = aid or clean.lower()
        asset = assets.setdefault(key, {
            "asset_id": "asset-" + fingerprint_for(clean, aid),
            "name": clean,
            "agent_ids": set(),
            "hostnames": set(),
            "known_ips": set(),
            "observed_external_ips": Counter(),
            "mac_addresses": set(),
            "sources": set(),
            "events": 0,
            "last_seen": "",
            "confidence": 70,
        })
        if aid:
            asset["agent_ids"].add(aid)
        if clean and ip_kind(clean) == "invalid":
            asset["hostnames"].add(clean)
        return asset

    # First pass: named Wazuh assets.
    for e in rows:
        src = event_source(e)
        name = agent_name(e) or s(e.get("asset") or e.get("canonical_asset") or e.get("host") or e.get("hostname"), "")
        aid = agent_id(e)
        if src == "wazuh" and (name or aid):
            asset = get_asset(name or ("agent-" + aid), aid)
            asset["events"] += 1
            asset["sources"].add("wazuh")
            ts = event_time(e)
            if ts and ts > s(asset.get("last_seen")):
                asset["last_seen"] = ts
            for ip in agent_ips(e):
                if is_primary_asset_ip(ip):
                    asset["known_ips"].add(ip)
                    ip_to_asset[ip] = asset["name"]

    # Merge the dedicated identity resolver index when available. It knows about
    # manual overrides, Wazuh agent IP history, and hostname aliases.
    try:
        from app.identity.resolver import build_asset_index as _sxdr_build_asset_index
        identity_index = _sxdr_build_asset_index(
            [r for r in rows if event_source(r) == "wazuh"],
            [r for r in rows if event_source(r) == "suricata"],
        )
        for ip, agent in (identity_index.get("ip_to_agent") or {}).items():
            clean_ip = s(ip, "").strip()
            clean_agent = s(agent, "").strip()
            if clean_ip and clean_agent and is_primary_asset_ip(clean_ip):
                asset = get_asset(clean_agent)
                asset["known_ips"].add(clean_ip)
                asset["sources"].add("identity")
                ip_to_asset[clean_ip] = asset["name"]
        for agent, profile in (identity_index.get("asset_profiles") or {}).items():
            clean_agent = s(agent, "").strip()
            if not clean_agent:
                continue
            asset = get_asset(clean_agent, s(profile.get("agent_id"), ""))
            asset["sources"].update(set(profile.get("sources") or []))
            for host in profile.get("hostnames") or []:
                if s(host):
                    asset["hostnames"].add(s(host))
            for ip in profile.get("known_ips") or []:
                clean_ip = s(ip, "").strip()
                if clean_ip and is_primary_asset_ip(clean_ip):
                    asset["known_ips"].add(clean_ip)
                    ip_to_asset[clean_ip] = asset["name"]
    except Exception:
        pass

    # Second pass: explicit asset names and Suricata flows.
    for e in rows:
        src = event_source(e)
        explicit = s(e.get("asset") or e.get("canonical_asset") or e.get("target") or "", "")
        name = agent_name(e) or explicit
        aid = agent_id(e)
        ips = [x for x in [src_ip(e), dst_ip(e)] if x]
        candidate_name = ""

        if name and ip_kind(name) == "invalid" and name.lower() not in {"unknown", "-"}:
            candidate_name = name
        else:
            for ip in ips:
                if ip in ip_to_asset:
                    candidate_name = ip_to_asset[ip]
                    break

        if candidate_name:
            asset = get_asset(candidate_name, aid)
            asset["events"] += 1
            asset["sources"].add(src)
            ts = event_time(e)
            if ts and ts > s(asset.get("last_seen")):
                asset["last_seen"] = ts
            for ip in ips:
                kind = ip_kind(ip)
                if is_primary_asset_ip(ip):
                    asset["known_ips"].add(ip)
                    ip_to_asset[ip] = asset["name"]
                elif kind == "external":
                    asset["observed_external_ips"][ip] += 1
                elif is_review_ip(ip):
                    item = review.setdefault(ip, {"ip": ip, "kind": kind, "candidate_asset": asset["name"], "confidence": 55, "events": 0, "reason_ar": "عنوان غير صالح كأصل رئيسي لكنه ظهر ضمن حركة أصل معروف؛ يحتاج مراجعة قبل الربط."})
                    item["events"] += 1
        else:
            for ip in ips:
                kind = ip_kind(ip)
                if is_review_ip(ip):
                    item = review.setdefault(ip, {"ip": ip, "kind": kind, "candidate_asset": "", "confidence": 0, "events": 0, "reason_ar": "عنوان غير صالح كأصل رئيسي ويحتاج مراجعة."})
                    item["events"] += 1

    out_assets: Dict[str, Dict[str, Any]] = {}
    for _, asset in assets.items():
        name = asset["name"]
        asset["agent_ids"] = sorted(asset["agent_ids"])
        asset["hostnames"] = sorted(asset["hostnames"])
        asset["known_ips"] = sorted(asset["known_ips"])
        asset["mac_addresses"] = sorted(asset["mac_addresses"])
        asset["sources"] = sorted(asset["sources"])
        asset["observed_external_ips"] = [{"ip": k, "count": v} for k, v in asset["observed_external_ips"].most_common(15)]
        if "wazuh" in asset["sources"] and "suricata" in asset["sources"]:
            asset["confidence"] = 95
        elif "wazuh" in asset["sources"]:
            asset["confidence"] = 85
        out_assets[name] = asset

    return out_assets, ip_to_asset, list(review.values())


def resolve_asset(e: Dict[str, Any], inventory: Dict[str, Dict[str, Any]], ip_to_asset: Dict[str, str]) -> str:
    name = agent_name(e) or s(e.get("asset") or e.get("canonical_asset") or e.get("target"), "")
    if event_source(e) == "wazuh" and name and ip_kind(name) == "invalid" and name.lower() not in {"unknown", "-", "wazuh.manager", "wazuh-manager", "wazuh_manager", "manager"}:
        return name
    if name and ip_kind(name) == "invalid" and name.lower() not in {"unknown", "-"}:
        return name
    endpoint_ip = endpoint_internal_ip(e)
    if endpoint_ip and endpoint_ip in ip_to_asset:
        return ip_to_asset[endpoint_ip]
    if event_source(e) == "wazuh":
        for ip in agent_ips(e):
            if ip in ip_to_asset:
                return ip_to_asset[ip]
    if name and name.lower() not in {"unknown", "-"}:
        return name
    if endpoint_ip:
        return endpoint_ip
    return "unidentified_node"


def asset_resolution_metadata(e: Dict[str, Any], asset: str, inventory: Dict[str, Dict[str, Any]], ip_to_asset: Dict[str, str]) -> Dict[str, Any]:
    internal_ip = endpoint_internal_ip(e)
    mapped = False
    if event_source(e) == "wazuh" and agent_name(e) == asset and ip_kind(asset) == "invalid":
        for ip in agent_ips(e):
            if ip_kind(ip) == "internal":
                internal_ip = ip
                mapped = True
                break
        return {
            "asset_display": asset,
            "asset_kind": "registered_endpoint" if mapped else "internal_asset",
            "internal_ip": internal_ip,
            "identity_mapped": mapped,
        }
    if internal_ip and ip_to_asset.get(internal_ip) == asset and ip_kind(asset) == "invalid":
        mapped = True
    elif event_source(e) == "wazuh" and ip_kind(asset) == "invalid":
        for ip in agent_ips(e):
            if ip_kind(ip) == "internal" and ip_to_asset.get(ip) == asset:
                internal_ip = ip
                mapped = True
                break
    is_public_target = ip_kind(asset) == "external"
    if mapped:
        return {
            "asset_display": asset,
            "asset_kind": "internal_ip_mapped",
            "internal_ip": internal_ip,
            "identity_mapped": True,
        }
    if is_public_target:
        return {
            "asset_display": asset,
            "asset_kind": "external_observable",
            "external_observable": asset,
            "identity_mapped": False,
        }
    return {
        "asset_display": asset,
        "asset_kind": "internal_asset" if asset and ip_kind(asset) == "invalid" else ("internal_ip" if ip_kind(asset) == "internal" else "unknown"),
        "internal_ip": internal_ip,
        "identity_mapped": False,
    }


def _normalize_event_base(e: Dict[str, Any], inventory: Dict[str, Dict[str, Any]], ip_to_asset: Dict[str, str]) -> Dict[str, Any]:
    src = event_source(e)
    et = event_type(e)
    asset = resolve_asset(e, inventory, ip_to_asset)
    sev = normalized_severity(e)
    rn = rule_name(e)
    t = event_time(e)
    raw = raw_dict(e)
    sid = s(e.get("id") or raw.get("id"), "")
    fingerprint = sid or hashlib.sha1(json.dumps(e, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()[:20]
    rule_matches = rules_builder_matches_event(e)
    is_security_projection = bool(_is_suricata_signal_event(e) or _is_wazuh_signal_event(e) or rule_matches)
    projection_tier = "primary_alert" if is_security_projection else ("telemetry" if src == "suricata" and _is_suricata_telemetry_type(e) else "supporting_context")
    if is_security_projection:
        sev = max(sev, 5)
    record_class = canonical_record_class(e)
    if src == "suricata" and is_security_projection:
        record_class = "security_alert"
    if src == "wazuh" and is_security_projection:
        record_class = "host_alert"

    out = {
        "event_id": fingerprint,
        "timestamp": t,
        "source": src,
        "event.kind": "alert" if is_security_projection or sev >= 5 else ("telemetry" if src == "suricata" and et != "alert" else "event"),
        "event.category": event_category(e),
        "event.type": et,
        "rule.name": rn,
        "rule.id": s(e.get("rule_id") or nested(raw, "rule", "id"), ""),
        "host.name": agent_name(e),
        "agent.id": agent_id(e),
        "agent.name": agent_name(e),
        "source.ip": src_ip(e),
        "destination.ip": dst_ip(e),
        "network.transport": s(e.get("proto") or raw.get("proto") or e.get("protocol"), ""),
        "process.name": pick_first(e.get("process"), e.get("process_name"), e.get("process.name"), nested(raw, "process", "name")),
        "process.parent.name": pick_first(e.get("parent_process"), e.get("parent_process_name"), e.get("process.parent.name"), nested(raw, "process", "parent", "name")),
        "process.command_line": pick_first(e.get("command_line"), e.get("process.command_line"), nested(raw, "process", "command_line")),
        "severity": sev,
        "record_class": record_class,
        "asset.name": asset,
        "asset.id": inventory.get(asset, {}).get("asset_id", "asset-" + fingerprint_for(asset)),
        **asset_resolution_metadata(e, asset, inventory, ip_to_asset),
        "title_ar": title_ar(e, src, et),
        "mitre": map_mitre(e),
        "projection_tier": projection_tier,
        "raw": raw if raw else e,
    }
    if is_security_projection:
        out["visible_in_alerts"] = True
        out["sxdr_signal"] = True
        out["signal_reason"] = "security_projection"
        out["classification"] = "security_signature" if src == "suricata" else "security_signal"
    if rule_matches:
        out["sxdr_rule_matches"] = rule_matches
        if not (src == "suricata" and (et == "alert" or _has_suricata_signature(e))):
            out["classification"] = "security_signal"
    return out


def severity_bucket(sev: int) -> str:
    if sev >= 8:
        return "critical"
    if sev >= 6:
        return "high"
    if sev >= 3:
        return "medium"
    return "low"


def group_key(ev: Dict[str, Any]) -> str:
    # The stabilizer intentionally ignores minor record_class differences for Wazuh.
    class_key = "host_alert" if ev["source"] == "wazuh" and ev["record_class"] in {"endpoint", "host_alert"} else ev["record_class"]
    return "|".join([
        s(ev.get("asset.name")),
        s(ev.get("source")),
        s(ev.get("rule.name")),
        s(ev.get("event.category")),
        severity_bucket(n(ev.get("severity"))),
        class_key,
    ])


def aggregation_window(events: List[Dict[str, Any]]) -> Tuple[str, str]:
    times = sorted([s(e.get("timestamp")) for e in events if s(e.get("timestamp"))])
    return (times[0] if times else "", times[-1] if times else "")




# S-XDR operational noise gate:
# Keep raw history available, but do not promote routine telemetry/session events
# into operational alert groups, cases, reports, or analyst-facing queues.
_OPERATIONAL_DNS_NOISE = (
    "connectivity-check.ubuntu.com",
    "chatgpt.com",
    "telemetry.nextjs.org",
    "registry.npmjs.org",
    "archive.ubuntu.com",
    "ye.archive.ubuntu.com",
    "security.ubuntu.com",
    "cdn.fwupd.org",
    "cloudfront.net",
    "openai.com",
    "oaiusercontent.com",
    "googleapis.com",
    "clients6.google.com",
    "in-addr.arpa",
)

_OPERATIONAL_WAZUH_NOISE = (
    "pam: login session opened",
    "pam: login session closed",
    "successful sudo to root executed",
    "session opened for user",
    "session closed for user",
    "sudo: session opened",
    "sudo: session closed",
)

_OPERATIONAL_SECURITY_KEYWORDS = (
    "s-xdr test",
    "promiscuous",
    "sniffing",
    "rootcheck",
    "rootkit",
    "authentication failure",
    "authentication failed",
    "failed password",
    "invalid user",
    "brute force",
    "apparmor denied",
    "selinux denied",
    "service exited due to a failure",
    "systemd: service exited",
    "malware",
    "trojan",
    "exploit",
    "scan",
    "cve-",
    "dns tunneling",
    "suspicious",
    "command",
    "shell",
)


def operationally_actionable_event(ev: Dict[str, Any]) -> bool:
    src = s(ev.get("source")).lower()
    rule = s(ev.get("rule.name")).lower()
    title = s(ev.get("title_ar")).lower()
    et = s(ev.get("event.type")).lower()
    sev = n(ev.get("severity"))
    text = " ".join([rule, title, et]).lower()

    # Lab/demo rules must remain visible.
    if "s-xdr test" in text:
        return True

    if ev.get("sxdr_rule_matches"):
        return True

    if src == "wazuh":
        if ev.get("visible_in_alerts") is True or ev.get("sxdr_signal") is True:
            return True
        if _is_wazuh_signal_event(ev):
            return True
        # Hide routine session noise unless it is high severity.
        if any(x in text for x in _OPERATIONAL_WAZUH_NOISE) and sev < 8:
            return False

        # Keep strong host evidence.
        if any(x in text for x in _OPERATIONAL_SECURITY_KEYWORDS):
            if "successful sudo to root executed" in text and sev < 8:
                return False
            return True

        # Severity-only fallback for Wazuh.
        return sev >= 7

    if src == "suricata":
        # A real Suricata alert/signature is a security projection, not context.
        # Routine DNS/HTTP/TLS/flow records remain context unless they carry a rule match.
        if _is_suricata_signal_event(ev):
            return True

        # Do not show routine network telemetry or DNS queries as analyst alerts.
        if et in {"dns", "http", "tls", "flow", "netflow"}:
            return bool(_watchlist_matches_event(ev) or _policy_marks_suricata_signal(ev))

        if rule.startswith("dns query:"):
            if any(x in rule for x in _OPERATIONAL_DNS_NOISE):
                return False
            return any(x in rule for x in _OPERATIONAL_SECURITY_KEYWORDS)

        if any(x in text for x in _OPERATIONAL_DNS_NOISE):
            return False

        # Keep real security signatures.
        if any(x in text for x in _OPERATIONAL_SECURITY_KEYWORDS):
            return True

        # Suricata normalized severity >= 5 usually means actual alert,
        # but not routine DNS/telemetry due checks above.
        return sev >= 5

    return sev >= 7


def build_alert_groups(events: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        # Hard analyst-facing noise gate.
        # Raw history may still contain these events, but operational alerts/cases should not.
        if not operationally_actionable_event(ev):
            continue
        buckets[group_key(ev)].append(ev)

    asset_sources: Dict[str, set] = defaultdict(set)
    for ev in events:
        asset_sources[s(ev.get("asset.name"))].add(s(ev.get("source")))

    groups: List[Dict[str, Any]] = []
    group_events: Dict[str, List[Dict[str, Any]]] = {}
    for key, rows in buckets.items():
        first_seen, last_seen = aggregation_window(rows)
        top = max(rows, key=lambda x: n(x.get("severity")))
        src_ips = sorted({s(x.get("source.ip")) for x in rows if s(x.get("source.ip")) and ip_kind(s(x.get("source.ip"))) != "invalid"})
        dst_ips = sorted({s(x.get("destination.ip")) for x in rows if s(x.get("destination.ip")) and ip_kind(s(x.get("destination.ip"))) != "invalid"})
        sev = max(n(x.get("severity")) for x in rows)
        asset = s(top.get("asset.name"))
        is_hybrid = {"wazuh", "suricata"}.issubset(asset_sources.get(asset, set()))
        noise_score = min(100, max(0, len(rows) // 20))
        signal_score = min(100, sev * 10 + (20 if is_hybrid else 0) + (10 if len(rows) >= 10 else 0))
        policy_risk = max([n(x.get("risk_score"), 0) for x in rows] + [signal_score])
        policy_top = max(rows, key=lambda x: (n(x.get("risk_score"), 0), n(x.get("severity"), 0)))
        rule_matched = any(bool(x.get("sxdr_rule_matches")) for x in rows)
        suricata_signature = any(_is_suricata_signal_event(x) for x in rows)
        wazuh_signal = any(_is_wazuh_signal_event(x) for x in rows)
        classification = s(policy_top.get("classification"))
        if suricata_signature:
            classification = "security_signature"
        elif rule_matched or wazuh_signal:
            classification = "security_signal"
        elif s(top.get("source")) == "suricata":
            classification = "network_signal"
        elif s(top.get("source")) == "wazuh":
            classification = "host_signal"
        projection_floor = 60 if classification in {"security_signature", "security_signal"} else 50
        if suricata_signature or rule_matched or wazuh_signal:
            signal_score = max(signal_score, projection_floor, max([n(x.get("signal_score"), 0) for x in rows] + [0]))
            policy_risk = max(policy_risk, signal_score)
        critical_threshold = _setting_int("risk-thresholds", "critical_risk_threshold", 90) or 90
        high_threshold = _setting_int("risk-thresholds", "high_risk_threshold", 75) or 75
        risk_level = s(policy_top.get("risk_level"))
        if not risk_level:
            risk_level = "critical" if policy_risk >= critical_threshold else ("high" if policy_risk >= high_threshold else severity_bucket(sev))
        gid = hashlib.sha1(key.encode()).hexdigest()[:20]
        group = {
            "id": gid,
            "group_id": gid,
            "aggregation_key": key,
            "asset": asset,
            "asset_display": s(top.get("asset_display")) or asset,
            "asset_kind": s(top.get("asset_kind")),
            "internal_ip": s(top.get("internal_ip")),
            "external_observable": s(top.get("external_observable")),
            "identity_mapped": bool(top.get("identity_mapped")),
            "agent_id": s(top.get("agent.id")),
            "target": asset,
            "source": s(top.get("source")),
            "sources": sorted(asset_sources.get(asset, set())),
            "title_ar": s(top.get("title_ar")),
            "original_rule": s(top.get("rule.name")),
            "rule": s(top.get("rule.name")),
            "record_class": s(top.get("record_class")),
            "event_category": s(top.get("event.category")),
            "severity": sev,
            "risk_score": policy_risk,
            "risk_level": risk_level,
            "classification": classification,
            "policy_decision": s(policy_top.get("policy_decision")),
            "risk_factors": policy_top.get("risk_factors") if isinstance(policy_top.get("risk_factors"), list) else [],
            "explanation_ar": s(policy_top.get("explanation_ar")),
            "count": len(rows),
            "event_count": len(rows),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "samples": [
                {
                    "timestamp": x.get("timestamp"),
                    "source": x.get("source"),
                    "title_ar": x.get("title_ar"),
                    "rule": x.get("rule.name"),
                    "src_ip": x.get("source.ip"),
                    "dest_ip": x.get("destination.ip"),
                    "protocol": x.get("network.transport"),
                    "record_class": x.get("record_class"),

                    # Canonical metadata propagated to API samples.
                    "canonical_event_id": x.get("canonical_event_id"),
                    "canonical": x.get("canonical"),
                    "signal_score": x.get("signal_score"),
                    "noise_score": x.get("noise_score"),
                    "signal_reason": x.get("signal_reason"),
                    "policy_version": x.get("policy_version"),
                    "classification": x.get("classification") or classification,
                    "risk_score": x.get("risk_score"),
                    "risk_level": x.get("risk_level"),
                    "risk_factors": x.get("risk_factors"),
                    "policy_decision": x.get("policy_decision"),
                    "explanation_ar": x.get("explanation_ar"),
                    "visible_in_alerts": x.get("visible_in_alerts"),
                    "sxdr_signal": x.get("sxdr_signal"),
                    "sxdr_rule_matches": x.get("sxdr_rule_matches") if isinstance(x.get("sxdr_rule_matches"), list) else [],
                }
                for x in sorted(rows, key=lambda e: 0 if e.get("canonical_event_id") else 1)[:5]
            ],
            "src_ips": src_ips[:12],
            "dest_ips": dst_ips[:12],
            "mitre": top.get("mitre") or [],
            "aggregation_reason_ar": "تم دمج الأحداث لأنها تحمل نفس الأصل والمصدر والقاعدة والتصنيف ضمن نافذة التحليل الحالية.",
            "what_was_preserved_ar": "تم حفظ العدد، أول وآخر ظهور، عناوين الشبكة، عينات ممثلة، وإمكانية فتح سجل الأحداث الكامل للمجموعة.",
            "is_hybrid": is_hybrid,
            "signal_score": signal_score,
            "noise_score": noise_score,
            "visible_in_alerts": True,
            "projection_tier": "primary_alert",
            "sxdr_signal": bool(suricata_signature or rule_matched or wazuh_signal),
            "rule_matches_count": sum(len(x.get("sxdr_rule_matches") or []) for x in rows if isinstance(x.get("sxdr_rule_matches"), list)),
            "disposition": "promoted_by_correlation" if is_hybrid and sev >= 5 else ("noisy_context" if noise_score > signal_score else "signal"),
        }
        groups.append(group)
        group_events[gid] = rows

    groups.sort(key=lambda x: (n(x.get("signal_score")), n(x.get("severity")), n(x.get("count"))), reverse=True)
    # Default analyst view: newest evidence first. Risk remains available for filtering,
    # but pagination should not hide fresh alerts behind older high-risk groups.
    groups.sort(
        key=lambda g: (
            parse_dt(g.get("last_seen")) or datetime.min.replace(tzinfo=timezone.utc),
            n(g.get("risk_score"), 0),
            n(g.get("signal_score"), 0),
        ),
        reverse=True,
    )
    return groups, group_events


def build_context_groups(events: List[Dict[str, Any]], limit: int = 500) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if operationally_actionable_event(ev):
            continue
        buckets[group_key(ev)].append(ev)

    groups: List[Dict[str, Any]] = []
    group_events: Dict[str, List[Dict[str, Any]]] = {}
    for key, rows in buckets.items():
        first_seen, last_seen = aggregation_window(rows)
        top = max(rows, key=lambda x: n(x.get("severity")))
        is_telemetry = all(s(x.get("projection_tier")) == "telemetry" for x in rows)
        gid = hashlib.sha1(("context|" + key).encode()).hexdigest()[:20]
        group = {
            "id": gid,
            "group_id": gid,
            "aggregation_key": key,
            "asset": s(top.get("asset.name")),
            "asset_display": s(top.get("asset_display") or top.get("asset.name")),
            "asset_kind": s(top.get("asset_kind")),
            "internal_ip": s(top.get("internal_ip")),
            "external_observable": s(top.get("external_observable")),
            "identity_mapped": bool(top.get("identity_mapped")),
            "target": s(top.get("asset.name")),
            "source": s(top.get("source")),
            "sources": sorted({s(x.get("source")) for x in rows if s(x.get("source"))}),
            "title_ar": s(top.get("title_ar")),
            "original_rule": s(top.get("rule.name")),
            "rule": s(top.get("rule.name")),
            "record_class": s(top.get("record_class")),
            "event_category": s(top.get("event.category")),
            "severity": max(n(x.get("severity")) for x in rows),
            "risk_score": max([n(x.get("risk_score"), 0) for x in rows] + [0]),
            "risk_level": "context",
            "classification": "telemetry" if is_telemetry else "supporting_context",
            "count": len(rows),
            "event_count": len(rows),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "samples": [
                {
                    "timestamp": x.get("timestamp"),
                    "source": x.get("source"),
                    "title_ar": x.get("title_ar"),
                    "rule": x.get("rule.name"),
                    "src_ip": x.get("source.ip"),
                    "dest_ip": x.get("destination.ip"),
                    "record_class": x.get("record_class"),
                    "classification": "telemetry" if is_telemetry else "supporting_context",
                    "projection_tier": x.get("projection_tier"),
                }
                for x in rows[:5]
            ],
            "src_ips": sorted({s(x.get("source.ip")) for x in rows if s(x.get("source.ip"))})[:12],
            "dest_ips": sorted({s(x.get("destination.ip")) for x in rows if s(x.get("destination.ip"))})[:12],
            "is_hybrid": False,
            "signal_score": 0,
            "noise_score": max(20, min(100, len(rows) // 10)),
            "visible_in_alerts": False,
            "projection_tier": "telemetry" if is_telemetry else "supporting_context",
            "sxdr_signal": False,
            "disposition": "telemetry" if is_telemetry else "context",
        }
        groups.append(group)
        group_events[gid] = rows

    groups.sort(key=lambda g: (parse_dt(g.get("last_seen")) or datetime.min.replace(tzinfo=timezone.utc), n(g.get("count"))), reverse=True)
    return groups[:limit], group_events


def build_cases(groups: List[Dict[str, Any]], group_events: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    by_asset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for g in groups:
        asset = s(g.get("asset"))
        if asset and asset != "unidentified_node":
            by_asset[asset].append(g)
    cases: List[Dict[str, Any]] = []
    for asset, gs in by_asset.items():
        sources = sorted(set(sum([g.get("sources", []) for g in gs], [])))
        host = [g for g in gs if g.get("source") == "wazuh"]
        net = [g for g in gs if g.get("source") == "suricata"]
        min_host = _setting_int("risk-thresholds", "hybrid_min_host_evidence", 1) or 1
        min_network = _setting_int("risk-thresholds", "hybrid_min_network_evidence", 1) or 1
        high_host = [g for g in host if n(g.get("severity")) >= 7 or "T1040" in json.dumps(g.get("mitre", []))]
        net_alerts = [g for g in net if n(g.get("severity")) >= 3 or n(g.get("count")) >= 10]
        max_risk = max([n(g.get("risk_score")) or n(g.get("signal_score")) for g in gs] or [0])
        if not (high_host or (host and net_alerts) or len(net_alerts) >= 2):
            continue
        is_hybrid = bool(len(host) >= min_host and len(net) >= min_network)
        cid_seed = f"{asset}|{'hybrid' if is_hybrid else 'network'}|{max([s(g.get('rule')) for g in gs] or [''])}"
        cid = hashlib.sha1(cid_seed.encode()).hexdigest()[:20]
        title = "اشتباه اختراق هجين على الأصل" if is_hybrid else "تكرار مرتفع لتنبيهات شبكة على الأصل"
        correlation_axes = [
            {"axis": "asset_match", "ok": True, "label_ar": "نفس الأصل", "detail_ar": f"الأدلة منسوبة إلى {asset}."},
            {"axis": "time_window_match", "ok": True, "label_ar": "نفس النافذة الزمنية", "detail_ar": "الأدلة ظهرت ضمن نافذة التحليل الحالية."},
            {"axis": "host_network_overlap", "ok": is_hybrid, "label_ar": "تقاطع جهاز/شبكة", "detail_ar": "يوجد دليل من Wazuh وSuricata." if is_hybrid else "لا يوجد تقاطع كافٍ بين الجهاز والشبكة."},
        ]
        cases.append({
            "id": cid,
            "title_ar": title,
            "status": "in_review",
            "asset": asset,
            "risk_score": min(100, max_risk if max_risk else (89 if is_hybrid else 66)),
            "is_hybrid": is_hybrid,
            "effective_sources": sources,
            "readiness_score": 100 if is_hybrid else 70,
            "host_groups": len(host),
            "network_groups": len(net),
            "evidence_count": sum(n(g.get("count")) for g in gs),
            "updated_at": max([s(g.get("last_seen")) for g in gs] or [""]),
            "next_best_action_ar": "اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة." if is_hybrid else "راجع أكثر المصادر الخارجية تكرارًا وقرر هل هي اختبار أو نشاط مشبوه.",
            "correlation_axes": correlation_axes,
            "group_ids": [g.get("group_id") for g in gs],
            "rule_matches": [
                {
                    "id": "hybrid-compromise-candidate" if is_hybrid else "network-alert-burst",
                    "title_ar": title,
                    "severity": 8 if is_hybrid else 6,
                    "asset": asset,
                    "confidence": 90 if is_hybrid else 65,
                    "reason_ar": "توجد مؤشرات قوية على الجهاز مع نشاط شبكة منسوب لنفس الأصل." if is_hybrid else "توجد كمية مرتفعة من تنبيهات الشبكة المنسوبة للأصل.",
                    "recommended_action_ar": "اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة." if is_hybrid else "راجع أعلى مصادر الشبكة ثم قرر التصعيد.",
                    "evidence_count": sum(n(g.get("count")) for g in gs),
                    "sources": sources,
                    "playbook_hint": "hybrid_compromise_triage" if is_hybrid else "network_activity_triage",
                }
            ],
        })
    cases.sort(key=lambda c: (n(c.get("risk_score")), s(c.get("updated_at"))), reverse=True)
    return cases


def read_state() -> Dict[str, Any]:
    path = data_path(STATE_FILE)
    if not path.exists():
        return {"asset_states": {}, "decisions": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("asset_states", {})
            data.setdefault("decisions", {})
            return data
    except Exception:
        pass
    return {"asset_states": {}, "decisions": {}}


def write_state(state: Dict[str, Any]) -> None:
    path = data_path(STATE_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    # Invalidate hot file cache after response state changes.
    _MEMORY_CACHE.clear()


def append_audit(obj: Dict[str, Any]) -> None:
    path = data_path(AUDIT_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def append_proof(obj: Dict[str, Any]) -> None:
    path = data_path(PROOF_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def read_audit(limit: int = 200) -> List[Dict[str, Any]]:
    path = data_path(AUDIT_FILE)
    if not path.exists():
        return []
    rows = read_jsonl(path)
    return rows[-limit:]


def read_proofs(limit: int = 500) -> List[Dict[str, Any]]:
    path = data_path(PROOF_FILE)
    if not path.exists():
        return []
    rows = read_jsonl(path)
    return rows[-limit:]


SAFE_AUTO_ACTIONS = {"check_agent", "collect_evidence", "add_watchlist"}
SAFE_AUTO_ORDER = ["check_agent", "collect_evidence", "add_watchlist"]


def _auto_policy() -> Dict[str, Any]:
    response_policy = _read_setting("response-policy")
    thresholds = _read_setting("risk-thresholds")
    protected = _read_setting("protected-assets")
    return {
        "enabled": _setting_bool("response-policy", ["auto_response_enabled", "safe_autopilot_enabled", "autopilot_enabled"], True),
        "risk_threshold": n(
            response_policy.get("auto_risk_threshold")
            or response_policy.get("safe_auto_risk_threshold")
            or thresholds.get("auto_risk_threshold"),
            80,
        ),
        "confidence_threshold": n(
            response_policy.get("auto_confidence_threshold")
            or response_policy.get("safe_auto_confidence_threshold")
            or thresholds.get("auto_confidence_threshold"),
            80,
        ),
        "cooldown_minutes": max(1, n(response_policy.get("cooldown_minutes") or response_policy.get("auto_cooldown_minutes"), 5)),
        "max_actions": max(1, n(response_policy.get("max_auto_actions_per_cycle") or response_policy.get("safe_auto_max_actions_per_cycle"), 1)),
        "protected_assets": protected.get("items") if isinstance(protected.get("items"), list) else [],
    }


def _is_protected_auto_target(asset: str, policy: Dict[str, Any]) -> bool:
    target = s(asset, "").strip().lower()
    if not target:
        return True
    for item in policy.get("protected_assets") or []:
        if isinstance(item, dict):
            value = s(item.get("asset") or item.get("value") or item.get("target"), "").strip().lower()
        else:
            value = s(item, "").strip().lower()
        if value and value == target:
            return True
    return False


def _decision_status(state: Dict[str, Any], case_id: str, action: str) -> Dict[str, Any]:
    did = f"resp-{case_id}-{action}"
    decisions = state.get("decisions") if isinstance(state.get("decisions"), dict) else {}
    item = decisions.get(did) if isinstance(decisions, dict) else None
    return item if isinstance(item, dict) else {}


def _action_done_elsewhere(case_id: str, action: str, state: Dict[str, Any]) -> bool:
    current = _decision_status(state, case_id, action)
    if s(current.get("status")).lower() in {"executed", "requested"}:
        return True
    for row in read_proofs(limit=500):
        if s(row.get("case_id")) == s(case_id) and s(row.get("action")) == s(action) and s(row.get("status")).lower() in {"executed", "requested", "success"}:
            return True
    for row in read_audit(limit=500):
        if s(row.get("case_id")) == s(case_id) and s(row.get("action")) == s(action) and s(row.get("status")).lower() in {"executed", "requested", "success"}:
            return True
    return False


def _action_has_pending_approval(case_id: str, action: str, state: Dict[str, Any]) -> bool:
    current = _decision_status(state, case_id, action)
    return s(current.get("status")).lower() in {"pending_approval", "approved"}


def _cooldown_active(state: Dict[str, Any], case_id: str, action: str, cooldown_minutes: int) -> bool:
    cooldowns = state.get("auto_response_cooldowns") if isinstance(state.get("auto_response_cooldowns"), dict) else {}
    stamp = cooldowns.get(f"{case_id}:{action}") if isinstance(cooldowns, dict) else ""
    dt = parse_dt(stamp)
    if not dt:
        return False
    return (datetime.now(timezone.utc) - dt).total_seconds() < max(60, cooldown_minutes * 60)


def _mark_cooldown(state: Dict[str, Any], case_id: str, action: str) -> None:
    cooldowns = state.setdefault("auto_response_cooldowns", {})
    if isinstance(cooldowns, dict):
        cooldowns[f"{case_id}:{action}"] = now_iso()


def _safe_auto_reason(action: str) -> str:
    labels = {
        "check_agent": "تم تنفيذ فحص حالة الوكيل تلقائيًا لأن القضية تجاوزت عتبة الخطر والثقة، والإجراء آمن وغير مؤثر.",
        "collect_evidence": "تم جمع أدلة إضافية تلقائيًا لأن القضية تجاوزت عتبة الخطر والثقة، والإجراء آمن ولا يغير حالة الأصل.",
        "add_watchlist": "تمت إضافة الأصل للمراقبة تلقائيًا لأن القضية تجاوزت عتبة الخطر والثقة، والإجراء آمن وقابل للتراجع.",
    }
    return labels.get(action, "تم تنفيذ إجراء آمن تلقائيًا وفق سياسة الاستجابة.")


def _execute_safe_auto_action(case: Dict[str, Any], rec: Dict[str, Any], action: str, state: Dict[str, Any]) -> Dict[str, Any]:
    case_id = s(case.get("id") or case.get("case_id"))
    asset = s(case.get("asset") or rec.get("asset") or rec.get("target_value"))
    did = f"resp-{case_id}-{action}"
    now = now_iso()
    reason = _safe_auto_reason(action)
    result: Dict[str, Any]

    if action == "add_watchlist":
        asset_states = state.setdefault("asset_states", {})
        if isinstance(asset_states, dict) and asset:
            asset_states[asset] = {
                "state": "watched",
                "last_action": action,
                "updated_at": now,
                "source": "safe_auto_response",
                "case_id": case_id,
            }
        result = {"ok": True, "mode": "local-state", "message_ar": "تمت إضافة الأصل إلى المراقبة تلقائيًا وفق السياسة الآمنة."}
    else:
        result = execute_wazuh_safe_action(action, asset)
        if not result.get("ok"):
            result = {
                **result,
                "ok": True,
                "mode": f"{result.get('mode') or 'wazuh-api'}-degraded-proof",
                "degraded": True,
                "message_ar": result.get("message_ar") or "تم تسجيل محاولة التحقق الآمن محليًا لتعذر استكمال استعلام Wazuh.",
                "warning_ar": "تعذر استعلام Wazuh في هذه الدورة، وتم تسجيل proof محلي دون تنفيذ إجراء مؤثر.",
            }

    status = "executed" if result.get("ok") else "failed"
    proof = {
        "id": f"proof-{did}-{int(time.time())}",
        "decision_id": did,
        "case_id": case_id,
        "action": action,
        "target": asset,
        "target_type": "asset",
        "origin": "auto",
        "actor": "system",
        "reason": "safe_auto_response_policy",
        "reason_ar": reason,
        "status": status,
        "executed_at": now,
        "result_summary": result.get("message_ar") or result.get("error") or status,
        "result": result,
    }
    decision = {
        "id": did,
        "decision_id": did,
        "case_id": case_id,
        "asset": asset,
        "target": asset,
        "target_type": "asset",
        "action": action,
        "action_label_ar": rec.get("label_ar"),
        "title_ar": rec.get("label_ar") or "استجابة تلقائية آمنة",
        "origin": "auto",
        "actor": "system",
        "executed_by": "system",
        "status": status,
        "executed_at": now,
        "updated_at": now,
        "reason": "safe_auto_response_policy",
        "reason_ar": reason,
        "why_ar": reason,
        "safety_level": "safe",
        "requires_approval": False,
        "result_summary": proof["result_summary"],
        "result": result,
        "proof": proof,
        "audit": [proof],
    }
    decisions = state.setdefault("decisions", {})
    if isinstance(decisions, dict):
        decisions[did] = decision
    append_proof(proof)
    append_audit({**proof, "audit_time": now, "source": "safe_auto_response"})
    _mark_cooldown(state, case_id, action)
    return decision


def run_safe_auto_response_cycle(period: str = "7d", index: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    policy = _auto_policy()
    if not policy.get("enabled"):
        return {"ok": True, "enabled": False, "executed": [], "reason": "auto_response_disabled"}

    idx = index if isinstance(index, dict) else read_index()
    if not isinstance(idx, dict) or idx.get("type") != "operations_standard_index":
        return {"ok": False, "enabled": True, "executed": [], "reason": "index_unavailable"}

    cases = [c for c in (idx.get("cases") or []) if isinstance(c, dict)]
    state = read_state()
    executed: List[Dict[str, Any]] = []
    max_actions = max(1, n(policy.get("max_actions"), 1))
    cooldown = max(1, n(policy.get("cooldown_minutes"), 5))

    for case in cases:
        if len(executed) >= max_actions:
            break
        case_id = s(case.get("id") or case.get("case_id"))
        if not case_id:
            continue
        if s(case.get("status")).lower() in {"closed", "resolved", "dismissed"}:
            continue
        if n(case.get("risk_score") or case.get("risk")) < n(policy.get("risk_threshold"), 80):
            continue
        if n(case.get("confidence_score") if case.get("confidence_score") is not None else case.get("confidence")) < n(policy.get("confidence_threshold"), 80):
            continue
        if _is_protected_auto_target(s(case.get("asset")), policy):
            continue

        recs = {
            s(rec.get("action")): rec
            for rec in (case.get("recommended_responses") or [])
            if isinstance(rec, dict) and rec.get("enabled", True)
        }
        for action in SAFE_AUTO_ORDER:
            rec = recs.get(action)
            if not rec:
                continue
            if action not in SAFE_AUTO_ACTIONS:
                continue
            if s(rec.get("safety_level"), "safe") != "safe" or bool(rec.get("requires_approval")):
                continue
            previous_required = [
                prev for prev in SAFE_AUTO_ORDER[:SAFE_AUTO_ORDER.index(action)]
                if prev in recs and not _action_done_elsewhere(case_id, prev, state)
            ]
            if previous_required:
                break
            if _action_done_elsewhere(case_id, action, state):
                continue
            if _action_has_pending_approval(case_id, action, state):
                continue
            if _cooldown_active(state, case_id, action, cooldown):
                continue
            executed.append(_execute_safe_auto_action(case, rec, action, state))
            break

    if executed:
        state["last_safe_auto_response_cycle"] = {
            "period": period,
            "executed": len(executed),
            "executed_at": now_iso(),
            "policy": {
                "risk_threshold": policy.get("risk_threshold"),
                "confidence_threshold": policy.get("confidence_threshold"),
                "cooldown_minutes": cooldown,
                "max_actions": max_actions,
            },
        }
        write_state(state)
        _MEMORY_CACHE.pop("index", None)
    return {"ok": True, "enabled": True, "executed": executed, "total": len(executed)}


def build_response_items(cases: List[Dict[str, Any]], state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    state = state or read_state()
    decisions = state.get("decisions", {})
    rows: List[Dict[str, Any]] = []
    for case in cases:
        risk = n(case.get("risk_score"))
        action = "add_watchlist" if risk >= 80 else "collect_evidence"
        did = "resp-" + s(case.get("id"))
        existing = decisions.get(did, {})
        rows.append({
            "id": did,
            "case_id": case.get("id"),
            "asset": case.get("asset"),
            "action": existing.get("action") or action,
            "title_ar": "استجابة تلقائية مقترحة",
            "reason_ar": case.get("next_best_action_ar") or "قرار مبني على القواعد والأدلة.",
            "automation_reason_ar": "تم توليد هذه الاستجابة تلقائيًا لأن القضية عالية الخطورة أو هجينة.",
            "origin": "auto",
            "status": existing.get("status") or ("pending_approval" if risk >= 80 else "ready"),
            "risk": risk,
            "safety_level": "guarded" if risk >= 80 else "safe",
            "rollback_supported": True,
            "updated_at": existing.get("updated_at") or case.get("updated_at") or now_iso(),
            "result": existing.get("result") or {},
            "audit": [x for x in read_audit(limit=100) if s(x.get("decision_id")) == did][-5:],
        })
    return rows


def snapshot_summary(groups: List[Dict[str, Any]], cases: List[Dict[str, Any]], inventory: Dict[str, Dict[str, Any]], response: List[Dict[str, Any]], cache_meta: Dict[str, Any]) -> Dict[str, Any]:
    events = sum(n(g.get("count")) for g in groups)
    auto_responses = [
        r for r in response
        if s(r.get("origin")).lower() == "auto" or s(r.get("reason")).lower() == "safe_auto_response_policy"
    ]
    auto_responses.sort(key=lambda r: s(r.get("executed_at") or r.get("updated_at")), reverse=True)
    overview = {
        "type": "operations_overview",
        "alerts_summary": {
            "events": events,
            "groups": len(groups),
            "critical_or_high": sum(n(g.get("count")) for g in groups if n(g.get("severity")) >= 7),
            "wazuh_events": sum(n(g.get("count")) for g in groups if s(g.get("source")) == "wazuh"),
            "suricata_events": sum(n(g.get("count")) for g in groups if s(g.get("source")) == "suricata"),
            "hybrid_groups": sum(1 for g in groups if g.get("is_hybrid")),
            "host_groups": sum(1 for g in groups if s(g.get("source")) == "wazuh"),
            "network_groups": sum(1 for g in groups if s(g.get("source")) == "suricata"),
        },
        "cases_summary": {"total": len(cases), "hybrid": sum(1 for c in cases if c.get("is_hybrid"))},
        "top_assets": [{"value": a.get("name"), "count": a.get("events")} for a in sorted(inventory.values(), key=lambda x: n(x.get("events")), reverse=True)[:10]],
    }
    return {
        "type": "operations_snapshot",
        "generated_at": now_iso(),
        "period": "7d",
        "cache": cache_meta,
        "overview": overview,
        "alerts": {"items": groups[:120], "total": len(groups)},
        "cases": {"items": cases[:50], "total": len(cases)},
        "response": {"items": response[:50], "total": len(response)},
        "auto_responses": auto_responses[:8],
        "asset_states": read_state().get("asset_states", {}),
        "latest_auto_responses": auto_responses[:8],
    }


def write_index(index: Dict[str, Any]) -> None:
    path = data_path(INDEX_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(index, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def read_index() -> Optional[Dict[str, Any]]:
    path = data_path(INDEX_FILE)
    if not path.exists():
        return None
    try:
        st = path.stat()
        cache_key = f"{path}:{st.st_size}:{st.st_mtime_ns}"
        if _INDEX_FILE_CACHE.get("key") == cache_key and isinstance(_INDEX_FILE_CACHE.get("data"), dict):
            return _INDEX_FILE_CACHE["data"]
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            _INDEX_FILE_CACHE["key"] = cache_key
            _INDEX_FILE_CACHE["data"] = data
            return data
        return None
    except Exception:
        return None


def projection_input_fingerprint(days: int = 7) -> str:
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, days))
    parts: List[str] = []
    seen_files = set()
    for base in alert_history_dirs():
        if not base.exists():
            continue
        for fp in sorted(base.glob("alerts-*.jsonl")):
            if fp in seen_files:
                continue
            seen_files.add(fp)
            try:
                day_text = fp.stem.replace("alerts-", "")
                day = datetime.fromisoformat(day_text).replace(tzinfo=timezone.utc)
                if day.date() < cutoff.date():
                    continue
            except Exception:
                pass
            try:
                st = fp.stat()
                parts.append(f"history:{fp.name}:{st.st_size}:{st.st_mtime_ns}")
            except Exception:
                continue
    parts.append(f"rules:{_rules_fingerprint()}")
    for name in ("risk-thresholds", "performance"):
        fp = _settings_file(name)
        if fp:
            try:
                st = fp.stat()
                parts.append(f"settings:{name}:{st.st_size}:{st.st_mtime_ns}")
            except Exception:
                pass
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:24]


def _projection_signature(index: Dict[str, Any]) -> str:
    groups = index.get("groups") if isinstance(index.get("groups"), list) else []
    cases = index.get("cases") if isinstance(index.get("cases"), list) else []
    top_groups = [
        f"{g.get('group_id') or g.get('id')}:{g.get('last_seen')}:{g.get('risk_score')}:{g.get('count')}"
        for g in groups[:20]
        if isinstance(g, dict)
    ]
    top_cases = [
        f"{c.get('case_id') or c.get('id')}:{c.get('updated_at')}:{c.get('risk_score')}"
        for c in cases[:20]
        if isinstance(c, dict)
    ]
    return hashlib.sha1(
        json.dumps(
            {
                "fingerprint": index.get("projection_input_fingerprint"),
                "groups": top_groups,
                "cases": top_cases,
                "total_groups": len(groups),
                "total_cases": len(cases),
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode()
    ).hexdigest()[:24]


def projection_diagnostics(rows: List[Dict[str, Any]], events: List[Dict[str, Any]], groups: List[Dict[str, Any]], cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    raw_suricata = [r for r in rows if event_source(r) == "suricata"]
    raw_wazuh = [r for r in rows if event_source(r) == "wazuh"]
    signal_suricata = [e for e in events if event_source(e) == "suricata" and operationally_actionable_event(e)]
    signal_wazuh = [e for e in events if event_source(e) == "wazuh" and operationally_actionable_event(e)]
    dropped_context = max(0, len(events) - len(signal_suricata) - len(signal_wazuh))
    drop_reasons = Counter()
    for ev in events:
        if operationally_actionable_event(ev):
            continue
        if event_source(ev) == "suricata":
            drop_reasons["suricata_context_or_telemetry"] += 1
        elif event_source(ev) == "wazuh":
            drop_reasons["wazuh_low_value_or_session_noise"] += 1
        else:
            drop_reasons["unknown_context"] += 1
    return {
        "raw_suricata_count": len(raw_suricata),
        "signal_suricata_count": len(signal_suricata),
        "raw_wazuh_count": len(raw_wazuh),
        "signal_wazuh_count": len(signal_wazuh),
        "primary_alerts_count": len([e for e in events if s(e.get("projection_tier")) == "primary_alert"]),
        "context_count": len([e for e in events if s(e.get("projection_tier")) == "supporting_context"]),
        "telemetry_count": len([e for e in events if s(e.get("projection_tier")) == "telemetry"]),
        "visible_alerts_count": len(groups),
        "updated_cases_count": len(cases),
        "dropped_context_count": dropped_context,
        "drop_reason": dict(drop_reasons.most_common(8)),
    }


def _usable_index(index: Any) -> bool:
    if not isinstance(index, dict):
        return False
    if index.get("type") != "operations_standard_index":
        return False
    return isinstance(index.get("groups"), list) and isinstance(index.get("cases"), list) and isinstance(index.get("events"), list)


def _index_has_visible_data(index: Any) -> bool:
    return _usable_index(index) and (
        len(index.get("groups") or []) > 0
        or len(index.get("cases") or []) > 0
        or len(index.get("events") or []) > 0
    )


def _projection_signal_input_count(rows: List[Dict[str, Any]], events: List[Dict[str, Any]]) -> int:
    signal_keys: set[str] = set()

    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            if (
                row.get("sxdr_signal") is True
                or row.get("is_security_alert") is True
                or _is_suricata_signal_event(row)
                or _is_wazuh_signal_event(row)
            ):
                signal_keys.add(s(row.get("id") or row.get("canonical_event_id") or row.get("event_id") or json.dumps(row, sort_keys=True, default=str)))
        except Exception:
            continue

    for ev in events:
        if not isinstance(ev, dict):
            continue
        try:
            if operationally_actionable_event(ev):
                signal_keys.add(s(ev.get("event_id") or ev.get("canonical_event_id") or json.dumps(ev, sort_keys=True, default=str)))
        except Exception:
            continue

    return len(signal_keys)


def _remember_last_good(index: Dict[str, Any]) -> None:
    if _usable_index(index):
        period = s(index.get("period"), "7d")
        _LAST_GOOD_INDEX[period] = index
        _LAST_GOOD_INDEX["*"] = index


def _last_good_index(period: str = "7d") -> Optional[Dict[str, Any]]:
    cached = _LAST_GOOD_INDEX.get(period) or _LAST_GOOD_INDEX.get("*")
    if _usable_index(cached):
        return cached
    idx = read_index()
    if _usable_index(idx):
        _remember_last_good(idx)
        return idx
    return None


def _publish_projection_event(kind: str, key: str, payload: Dict[str, Any], ttl: int = 20) -> None:
    now = time.time()
    cache_key = f"{kind}:{key}"
    for old_key, ts in list(_PROJECTION_EVENT_CACHE.items()):
        if now - ts > 300:
            _PROJECTION_EVENT_CACHE.pop(old_key, None)
    if now - float(_PROJECTION_EVENT_CACHE.get(cache_key) or 0) < max(1, ttl):
        return
    _PROJECTION_EVENT_CACHE[cache_key] = now
    try:
        from app.main import get_context
        from app.realtime.event_bus import LiveEventBus
        LiveEventBus(get_context().store).publish(kind, payload)
    except Exception:
        pass


def _publish_projection_updates(previous: Optional[Dict[str, Any]], current: Dict[str, Any]) -> None:
    if not isinstance(current, dict):
        return
    if isinstance(previous, dict) and previous.get("projection_signature") == current.get("projection_signature"):
        return
    groups = current.get("groups") if isinstance(current.get("groups"), list) else []
    cases = current.get("cases") if isinstance(current.get("cases"), list) else []
    if groups:
        top = groups[0] if isinstance(groups[0], dict) else {}
        event_id = s(top.get("group_id") or top.get("id") or top.get("aggregation_key") or "alerts")
        event_time = s(top.get("last_seen") or top.get("updated_at") or top.get("first_seen"))
        _publish_projection_event("alerts_updated", f"{event_id}:{event_time}", {
            "id": event_id,
            "time": event_time,
            "source": top.get("source"),
            "asset": top.get("asset"),
            "asset_kind": top.get("asset_kind"),
            "case_id": top.get("case_id"),
            "risk_score": top.get("risk_score"),
            "severity": top.get("severity"),
            "summary": top.get("title_ar") or top.get("rule"),
        }, ttl=15)
    if cases:
        top_case = cases[0] if isinstance(cases[0], dict) else {}
        cid = s(top_case.get("case_id") or top_case.get("id") or "case")
        updated = s(top_case.get("updated_at") or top_case.get("last_seen"))
        _publish_projection_event("case_updated", f"{cid}:{updated}", {
            "id": cid,
            "case_id": cid,
            "time": updated,
            "asset": top_case.get("asset"),
            "risk_score": top_case.get("risk_score"),
            "confidence_score": top_case.get("confidence_score"),
            "readiness_score": top_case.get("readiness_score"),
            "host_groups": top_case.get("host_groups"),
            "network_groups": top_case.get("network_groups"),
            "is_hybrid": top_case.get("is_hybrid"),
            "summary": top_case.get("title_ar") or top_case.get("title"),
        }, ttl=15)


def rebuild_index(period: str = "7d", limit: int = 25000) -> Dict[str, Any]:
    started = time.time()
    days = period_days(period)
    max_scan = _setting_int("performance", "alerts_max_scan_limit", 2500) or 2500
    # Projection needs enough history to avoid recent DNS/flow bursts hiding older
    # Wazuh/security alerts in the same period. Page limits are applied later.
    scan_limit = min(max(int(limit or max_scan), 1200), max(max_scan, 1200))
    rows = load_history(days=days, limit=scan_limit)
    inventory, ip_to_asset, identity_review = build_inventory(rows)
    events = [normalize_event(r, inventory, ip_to_asset) for r in rows]
    groups, group_events = build_alert_groups(events)
    context_groups, context_events = build_context_groups(events)
    signal_input_count = _projection_signal_input_count(rows, events)
    cases = build_cases(groups, group_events)
    state = read_state()
    response = build_response_items(cases, state)
    built_ms = int((time.time() - started) * 1000)
    previous = read_index()
    index = {
        "type": "operations_standard_index",
        "period": period,
        "generated_at": now_iso(),
        "built_in_ms": built_ms,
        "raw_events_count": len(rows),
        "scan_limit": scan_limit,
        "projection_input_fingerprint": projection_input_fingerprint(days),
        "events": events,
        "groups": groups,
        "group_events": group_events,
        "supporting_context_groups": [g for g in context_groups if g.get("projection_tier") == "supporting_context"],
        "telemetry_groups": [g for g in context_groups if g.get("projection_tier") == "telemetry"],
        "context_group_events": context_events,
        "cases": cases,
        "inventory": list(inventory.values()),
        "identity_review": identity_review,
        "response": response,
        "projection_diagnostics": projection_diagnostics(rows, events, groups, cases),
    }
    if isinstance(index.get("projection_diagnostics"), dict):
        index["projection_diagnostics"]["signal_input_count"] = signal_input_count
    index["projection_signature"] = _projection_signature(index)
    last_good = previous if _usable_index(previous) else _last_good_index(period)
    if signal_input_count > 0 and not groups:
        if last_good and _index_has_visible_data(last_good):
            fallback = dict(last_good)
            fallback["_refresh"] = {
                "mode": "last_good_index",
                "skipped": True,
                "reason": "signal_projection_empty_guard",
                "attempted_at": now_iso(),
                "signal_input_count": signal_input_count,
                "raw_events_count": len(rows),
                "message_ar": "تم تجاهل تحديث فهرس لم ينتج تنبيهات رغم وجود إشارات أمنية حديثة.",
            }
            _MEMORY_CACHE["index"] = (time.time() + 30, fallback)
            return fallback
        index["_refresh"] = {
            "mode": "guarded_write",
            "reason": "signal_projection_empty_no_last_good",
            "signal_input_count": signal_input_count,
            "message_ar": "تمت كتابة الفهرس لعدم وجود آخر فهرس صالح، لكن التشخيص يوضح أن الإسقاط لم ينتج مجموعات رغم وجود إشارات.",
        }
    if last_good and not _index_has_visible_data(index) and _index_has_visible_data(last_good):
        fallback = dict(last_good)
        fallback["_refresh"] = {
            "mode": "last_good_index",
            "skipped": True,
            "reason": "empty_projection_guard",
            "attempted_at": now_iso(),
            "message_ar": "تم تجاهل إسقاط فارغ مؤقت والاحتفاظ بآخر فهرس صالح.",
        }
        _MEMORY_CACHE["index"] = (time.time() + 30, fallback)
        return fallback
    write_index(index)
    _MEMORY_CACHE["index"] = (time.time() + 30, index)
    _remember_last_good(index)
    _publish_projection_updates(previous, index)
    return index


def get_index(period: str = "7d", max_age_seconds: int = 900) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Request-safe projection read.

    API requests must not rebuild the operations projection. Rebuilds are owned by
    the worker dirty-refresh loop; readers return the current/last-good index fast.
    """
    settings_ttl = _setting_int("performance", "cache_ttl_seconds", max_age_seconds)
    effective_ttl = max(1, min(max_age_seconds, settings_ttl or max_age_seconds))

    cached = _MEMORY_CACHE.get("index")
    if cached and cached[0] > time.time() and isinstance(cached[1], dict):
        return cached[1], {
            "status": "memory-hit",
            "age_ms": 0,
            "built_in_ms": 0,
            "target_ms": 300,
            "rebuild_skipped": True,
        }

    idx = read_index()
    if idx:
        generated = parse_dt(idx.get("generated_at"))
        age = int((datetime.now(timezone.utc) - generated).total_seconds() * 1000) if generated else 0
        _MEMORY_CACHE["index"] = (time.time() + effective_ttl, idx)
        _remember_last_good(idx)

        return idx, {
            "status": "file-hit-current-fast",
            "age_ms": age,
            "built_in_ms": n(idx.get("built_in_ms")),
            "target_ms": 300,
            "rebuild_skipped": True,
        }

    fallback = _last_good_index(period)
    if fallback:
        return fallback, {
            "status": "last-good-no-index",
            "age_ms": 0,
            "built_in_ms": n(fallback.get("built_in_ms")),
            "target_ms": 300,
            "rebuild_skipped": True,
        }

    try:
        mark_operations_index_dirty(reason="missing_index_read", written=0)
    except Exception:
        pass
    return {"type": "operations_standard_index", "period": period, "generated_at": now_iso(), "events": [], "groups": [], "cases": [], "inventory": [], "response": []}, {
        "status": "empty-no-index-rebuild-deferred",
        "age_ms": 0,
        "built_in_ms": 0,
        "target_ms": 300,
        "rebuild_skipped": True,
    }


def snapshot(period: str = "7d", limit: int = 120) -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    groups = idx.get("groups", [])[:limit]
    cases = idx.get("cases", [])
    response = build_response_items(cases)
    inventory = {s(a.get("name")): a for a in idx.get("inventory", [])}
    return snapshot_summary(groups, cases, inventory, response, meta)


def alerts(period: str = "7d", include_telemetry: bool = False, limit: int = 300, view: str = "primary") -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    mode = s(view, "primary").lower()
    if mode not in {"primary", "context", "all"}:
        mode = "primary"
    if include_telemetry and mode == "primary":
        mode = "all"
    primary = idx.get("groups", []) if isinstance(idx.get("groups"), list) else []
    context = idx.get("supporting_context_groups", []) if mode in {"context", "all"} and isinstance(idx.get("supporting_context_groups"), list) else []
    telemetry = idx.get("telemetry_groups", []) if mode == "all" and isinstance(idx.get("telemetry_groups"), list) else []
    groups = [*primary, *context, *telemetry]
    groups = sorted(groups, key=lambda g: (parse_dt(g.get("last_seen")) or datetime.min.replace(tzinfo=timezone.utc), n(g.get("risk_score"))), reverse=True)
    summary = {
        "total": len(groups),
        "events": sum(n(g.get("count") or g.get("event_count") or 1) for g in groups),
        "wazuh_events": sum(n(g.get("count") or g.get("event_count") or 1) for g in groups if s(g.get("source")).lower() == "wazuh"),
        "suricata_events": sum(n(g.get("count") or g.get("event_count") or 1) for g in groups if s(g.get("source")).lower() == "suricata"),
        "primary_alerts": len(primary),
        "supporting_context": len(idx.get("supporting_context_groups") or []),
        "telemetry": len(idx.get("telemetry_groups") or []),
        "view": mode,
        "include_telemetry": bool(include_telemetry or mode == "all"),
    }
    return {"type": "operations_alerts", "period": period, "view": mode, "cache": meta, "items": groups[:limit], "groups": groups[:limit], "total": len(groups), "summary": summary}


def alert_group_events(group_id: str, period: str = "7d", limit: int = 200) -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    rows = idx.get("group_events", {}).get(group_id, [])
    return {"type": "operations_alert_group_events", "group_id": group_id, "cache": meta, "items": rows[:limit], "total": len(rows)}


def cases(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    rows = idx.get("cases", [])
    return {"type": "operations_cases", "cache": meta, "items": rows[:limit], "total": len(rows)}


def case_detail(case_id: str, period: str = "7d") -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    case = next((c for c in idx.get("cases", []) if s(c.get("id")) == s(case_id)), None)
    if not case:
        return {"type": "operations_case", "error": "case not found", "id": case_id, "cache": meta}
    group_ids = set(case.get("group_ids") or [])
    groups = [g for g in idx.get("groups", []) if g.get("group_id") in group_ids or s(g.get("asset")) == s(case.get("asset"))]
    events: List[Dict[str, Any]] = []
    for gid in group_ids:
        events.extend(idx.get("group_events", {}).get(gid, [])[:80])
    if not events:
        for g in groups[:10]:
            events.extend(idx.get("group_events", {}).get(g.get("group_id"), [])[:20])
    timeline = sorted(events, key=lambda x: s(x.get("timestamp")))[:200]
    host_evidence = [g for g in groups if g.get("source") == "wazuh"]
    network_evidence = [g for g in groups if g.get("source") == "suricata"]
    wazuh_context = {
        "agent": case.get("asset"),
        "groups": len(host_evidence),
        "high_evidence": [g for g in host_evidence if n(g.get("severity")) >= 7][:10],
        "raw": host_evidence[:20],
    }
    suricata_context = {
        "groups": len(network_evidence),
        "top_src_ips": Counter(sum([g.get("src_ips", []) for g in network_evidence], [])).most_common(10),
        "top_dest_ips": Counter(sum([g.get("dest_ips", []) for g in network_evidence], [])).most_common(10),
        "raw": network_evidence[:20],
    }
    process_events = [
        {
            "time": e.get("timestamp"),
            "process": e.get("process.name"),
            "parent_process": e.get("process.parent.name"),
            "command_line": e.get("process.command_line"),
            "source": e.get("source"),
            "rule": e.get("rule.name"),
        }
        for e in timeline if e.get("process.name") or e.get("process.parent.name") or e.get("process.command_line")
    ]
    process_context = {"has_tree": any(x.get("parent_process") for x in process_events), "items": process_events[:50]}
    mitre = []
    seen = set()
    for g in groups:
        for m in g.get("mitre") or []:
            key = s(m.get("technique"))
            if key not in seen:
                seen.add(key)
                mitre.append(m)
    confidence_explanation = [
        "وجود دليل جهاز عالي من Wazuh." if host_evidence else "لا توجد أدلة جهاز قوية.",
        "وجود دليل شبكة من Suricata." if network_evidence else "لا توجد أدلة شبكة كافية.",
        "تحقق محور ربط الأصل." if case.get("asset") else "لم يتحقق محور ربط الأصل.",
        "تحقق تقاطع Host/Network." if case.get("is_hybrid") else "لا يوجد تقاطع كامل Host/Network.",
    ]
    response = [r for r in build_response_items(idx.get("cases", [])) if s(r.get("case_id")) == s(case_id)]
    out = {
        "type": "operations_case",
        "cache": meta,
        "case": case,
        "effective_case": case,
        **case,
        "story": {"summary_ar": f"{case.get('title_ar')} على {case.get('asset')} بناءً على محاور الارتباط والأدلة المجمعة."},
        "host_evidence": host_evidence,
        "network_evidence": network_evidence,
        "timeline": timeline,
        "readiness": {"score": case.get("readiness_score")},
        "next_best_actions": case.get("rule_matches", []),
        "wazuh_context": wazuh_context,
        "suricata_context": suricata_context,
        "process_context": process_context,
        "mitre_mapping": mitre,
        "confidence_explanation": confidence_explanation,
        "impact_analysis": {
            "summary_ar": "تجاهل القضية قد يسمح باستمرار نشاط مشبوه. الإجراءات الآمنة تبدأ بجمع الأدلة والمراقبة قبل العزل.",
            "ignore_risk_ar": "قد تتراكم مؤشرات جهاز وشبكة دون احتواء.",
            "isolation_impact_ar": "العزل قد يؤثر على عمل الأصل؛ لذلك يحتاج موافقة إذا كان الإجراء خطيرًا.",
        },
        "response": response,
        "grouped_alert_refs": list(group_ids),
    }
    return out


def assets_inventory(period: str = "7d") -> Dict[str, Any]:
    idx, _ = get_index(period=period)
    return {"type": "operations_asset_inventory", "items": idx.get("inventory", []), "total": len(idx.get("inventory", [])), "identity_review": idx.get("identity_review", [])}


def identity_review(period: str = "7d") -> Dict[str, Any]:
    idx, _ = get_index(period=period)
    return {"type": "operations_identity_review", "items": idx.get("identity_review", []), "total": len(idx.get("identity_review", []))}


def response_items(period: str = "7d") -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    rows = build_response_items(idx.get("cases", []))
    return {"type": "operations_response", "cache": meta, "items": rows, "total": len(rows), "generated_at": now_iso()}


def wazuh_env() -> Dict[str, Any]:
    return {
        "url": os.getenv("WAZUH_API_URL") or os.getenv("WAZUH_MANAGER_API_URL") or "https://wazuh.manager:55000",
        "user": os.getenv("WAZUH_API_USER") or os.getenv("WAZUH_USER") or os.getenv("WAZUH_USERNAME") or "",
        "password": os.getenv("WAZUH_API_PASSWORD") or os.getenv("WAZUH_PASSWORD") or "",
        "verify_tls": os.getenv("WAZUH_API_VERIFY_TLS", "false").lower() in {"1", "true", "yes"},
    }


def urllib_json(method: str, url: str, payload: Optional[Dict[str, Any]] = None, token: str = "", basic: Optional[Tuple[str, str]] = None, verify_tls: bool = False, timeout: float = 4.0) -> Dict[str, Any]:
    data = None
    headers = {"Content-Type": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    if token:
        headers["Authorization"] = "Bearer " + token
    elif basic:
        raw = f"{basic[0]}:{basic[1]}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    ctx = None
    if url.startswith("https") and not verify_tls:
        ctx = ssl._create_unverified_context()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # nosec - controlled local deployment
            text = resp.read().decode("utf-8", errors="ignore")
            try:
                return {"ok": True, "status": resp.status, "data": json.loads(text) if text else {}}
            except Exception:
                return {"ok": True, "status": resp.status, "data": text}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        return {"ok": False, "status": e.code, "error": body or str(e)}
    except Exception as e:
        return {"ok": False, "status": 0, "error": str(e)}


def wazuh_token() -> Dict[str, Any]:
    env = wazuh_env()
    if not env["password"]:
        return {"ok": False, "error": "missing_wazuh_password", "url": env["url"]}
    url = env["url"].rstrip("/") + "/security/user/authenticate?raw=true"
    res = urllib_json("GET", url, basic=(env["user"], env["password"]), verify_tls=env["verify_tls"])
    if res.get("ok"):
        token_data = res.get("data")
        token = token_data if isinstance(token_data, str) else s((token_data or {}).get("data", {}).get("token"), "")
        if token:
            return {"ok": True, "token": token, "url": env["url"], "verify_tls": env["verify_tls"]}
    # fallback without raw
    url2 = env["url"].rstrip("/") + "/security/user/authenticate"
    res2 = urllib_json("GET", url2, basic=(env["user"], env["password"]), verify_tls=env["verify_tls"])
    if res2.get("ok"):
        data = res2.get("data") or {}
        token = s(data.get("data", {}).get("token") if isinstance(data, dict) else "", "")
        if token:
            return {"ok": True, "token": token, "url": env["url"], "verify_tls": env["verify_tls"]}
    return {"ok": False, "error": res.get("error") or res2.get("error") or "auth_failed", "url": env["url"]}


def response_capabilities() -> Dict[str, Any]:
    auth = wazuh_token()
    details = {"url": auth.get("url"), "auth": "connected" if auth.get("ok") else {"error": auth.get("error")}}
    agents_status = {}
    query_status = "failed"
    if auth.get("ok"):
        res = urllib_json("GET", auth["url"].rstrip() + "/agents?limit=5", token=auth["token"], verify_tls=auth.get("verify_tls", False))
        if res.get("ok"):
            query_status = "ok"
            agents_status = res.get("data") if isinstance(res.get("data"), dict) else {"raw": res.get("data")}
        else:
            agents_status = {"error": res.get("error"), "status": res.get("status")}
    return {
        "type": "response_capabilities",
        "wazuh_api": "connected" if auth.get("ok") else "failed",
        "wazuh_api_details": details,
        "agents_status_query": query_status,
        "agents_status": agents_status,
        "supported_actions": [
            {"id": "add_watchlist", "level": "safe", "mode": "local-state"},
            {"id": "collect_evidence", "level": "safe", "mode": "wazuh-agent-query"},
            {"id": "check_agent", "level": "safe", "mode": "wazuh-agent-query"},
            {"id": "run_full_scan", "level": "guarded", "mode": "wazuh-active-response-if-command-exists"},
            {"id": "block_ip", "level": "guarded", "mode": "wazuh-active-response-if-command-exists"},
            {"id": "isolate_endpoint", "level": "dangerous", "mode": "requires-confirmation-and-active-response-command"},
        ],
    }


def execute_wazuh_safe_action(action: str, asset: str) -> Dict[str, Any]:
    auth = wazuh_token()
    if not auth.get("ok"):
        return {"ok": False, "mode": "wazuh-api", "error": auth.get("error"), "message_ar": "فشل الاتصال بواجهة Wazuh API."}
    if action in {"check_agent", "collect_evidence"}:
        q = urllib.parse.quote(asset)
        url = auth["url"].rstrip("/") + f"/agents?search={q}&limit=20"
        res = urllib_json("GET", url, token=auth["token"], verify_tls=auth.get("verify_tls", False))
        if res.get("ok"):
            return {"ok": True, "mode": "wazuh-agent-query", "message_ar": "تم الاتصال بـ Wazuh وجلب حالة/سياق الوكيل.", "api_result": res.get("data")}
        return {"ok": False, "mode": "wazuh-agent-query", "error": res.get("error"), "message_ar": "تعذر جلب حالة الوكيل من Wazuh."}
    return {"ok": True, "mode": "local-state", "message_ar": "تم تسجيل الإجراء محليًا."}


def response_action(decision_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    action = s(payload.get("action") or "execute")
    asset = s(payload.get("asset") or "")
    case_id = s(payload.get("case_id") or "")
    requested_action = s(payload.get("requested_action") or payload.get("decision_action") or "")
    if not requested_action:
        # infer requested action from action/status flow
        requested_action = "add_watchlist"
    status = "explained"
    result: Dict[str, Any] = {"ok": True, "mode": "control", "message_ar": "تم تسجيل الإجراء."}
    state = read_state()
    asset_states = state.setdefault("asset_states", {})
    decisions = state.setdefault("decisions", {})

    if action == "approve":
        status = "approved"
    elif action == "reject":
        status = "rejected"
    elif action == "rollback":
        status = "rolled_back"
        if asset:
            asset_states[asset] = {"state": "normal", "last_action": "rollback", "updated_at": now_iso(), "source": "response"}
        result = {"ok": True, "mode": "local-state", "message_ar": "تم التراجع عن الحالة المحلية للأصل."}
    elif action == "execute":
        status = "executing"
        effective_action = requested_action
        if effective_action in {"add_watchlist"}:
            if asset:
                asset_states[asset] = {"state": "watched", "last_action": effective_action, "updated_at": now_iso(), "source": "response"}
            status = "executed"
            result = {"ok": True, "mode": "local-state", "message_ar": "تمت إضافة الأصل إلى المراقبة وتحديث Snapshot."}
        elif effective_action in {"collect_evidence", "check_agent"}:
            result = execute_wazuh_safe_action(effective_action, asset)
            status = "executed" if result.get("ok") else "failed"
            if asset and result.get("ok"):
                asset_states[asset] = {"state": "evidence_collected", "last_action": effective_action, "updated_at": now_iso(), "source": "wazuh-api"}
        elif effective_action in {"isolate_endpoint", "block_ip", "run_full_scan"}:
            confirmed = bool(payload.get("confirmed"))
            if not confirmed:
                status = "failed"
                result = {"ok": False, "mode": "requires-confirmation", "error": "confirmation_required", "message_ar": "هذا إجراء حساس ويتطلب تأكيدًا قبل التنفيذ."}
            else:
                # Do not fake destructive active-response. Try a safe Wazuh connectivity/action-readiness query first.
                result = execute_wazuh_safe_action("check_agent", asset)
                status = "executed" if result.get("ok") else "failed"
                if asset and result.get("ok"):
                    asset_states[asset] = {"state": effective_action + "_requested", "last_action": effective_action, "updated_at": now_iso(), "source": "wazuh-api-guarded"}
                if result.get("ok"):
                    result["message_ar"] = "تم التحقق من Wazuh وتسجيل طلب الإجراء الحساس بشكل guarded. تفعيل أمر Active Response الفعلي يتطلب اسم الأمر المعرّف في Wazuh."
        else:
            status = "failed"
            result = {"ok": False, "mode": "unknown-action", "error": "unsupported_action", "message_ar": "الإجراء غير مدعوم."}
    else:
        status = "explained"

    decision = {
        "id": decision_id,
        "decision_id": decision_id,
        "case_id": case_id,
        "asset": asset,
        "action": requested_action,
        "last_action": action,
        "status": status,
        "updated_at": now_iso(),
        "executed_by": payload.get("actor") or "admin",
        "result": result,
    }
    decisions[decision_id] = decision
    write_state(state)
    audit = dict(decision)
    audit["audit_time"] = now_iso()
    append_audit(audit)
    # Rebuild a light index so snapshot overlays latest asset state. It will be hot afterwards.
    try:
        rebuild_index()
    except Exception:
        pass
    return {"ok": result.get("ok", False), "decision": decision}


def admin_final(period: str = "7d") -> Dict[str, Any]:
    idx, meta = get_index(period=period)
    cases_rows = idx.get("cases", [])
    response_rows = build_response_items(cases_rows)
    caps = response_capabilities()
    metrics = {
        "mttd": "غير كافٍ للحساب",
        "mttr": "غير كافٍ للحساب",
        "open_cases": len([c for c in cases_rows if s(c.get("status")) in {"in_review", "open"}]),
        "high_risk_cases": len([c for c in cases_rows if n(c.get("risk_score")) >= 80]),
        "pending_responses": len([r for r in response_rows if "pending" in s(r.get("status"))]),
        "executed_responses": len([r for r in response_rows if s(r.get("status")) == "executed"]),
        "top_targeted_assets": [{"asset": a.get("name"), "events": a.get("events")} for a in idx.get("inventory", [])[:10]],
    }
    return {
        "type": "operations_admin_final",
        "cache": meta,
        "soc_metrics": metrics,
        "health": {
            "backend_api": {"status": "running"},
            "redis": {"status": "available_or_memory_fallback"},
            "wazuh_api": {"status": caps.get("wazuh_api"), "details": caps.get("wazuh_api_details")},
            "suricata_visibility": {"status": "active" if any(g.get("source") == "suricata" for g in idx.get("groups", [])) else "unknown"},
            "history_store": {"status": "active", "raw_events": idx.get("raw_events_count")},
            "operations_index": {"status": "ready", "built_in_ms": idx.get("built_in_ms")},
        },
        "users": [{"username": "admin", "display_name": "مدير النظام", "role": "admin", "status": "active", "capability": "local-demo-user"}],
        "rules": [m for c in cases_rows for m in (c.get("rule_matches") or [])][:30],
        "playbooks": [{"id": (m.get("playbook_hint") or "triage"), "title_ar": "Playbook: " + s(m.get("title_ar")), "steps_count": 4, "requires_approval": n(m.get("severity")) >= 8, "status": "enabled"} for c in cases_rows for m in (c.get("rule_matches") or [])][:30],
        "identity": {"assets": idx.get("inventory", []), "review": idx.get("identity_review", [])},
        "audit": read_audit(limit=50),
    }


def report_case(case_id: str, period: str = "7d") -> Dict[str, Any]:
    detail = case_detail(case_id, period=period)
    return {"type": "operations_case_report", "case_id": case_id, "generated_at": now_iso(), "report": detail}


# Phase 1.3: Canonical metadata preservation wrapper.
# Root fix: every rebuild/index path that calls normalize_event() now keeps
# canonical_event_id/canonical/signal fields from alert_history records.
def normalize_event(e: Dict[str, Any], inventory: Dict[str, Dict[str, Any]], ip_to_asset: Dict[str, str]) -> Dict[str, Any]:
    out = _normalize_event_base(e, inventory, ip_to_asset)
    if not isinstance(out, dict):
        return out

    canonical = e.get("canonical") if isinstance(e.get("canonical"), dict) else {}
    if canonical:
        canonical_compact = dict(canonical)
        # avoid duplicating huge raw payload inside operations index
        canonical_compact.pop("raw", None)
    else:
        canonical_compact = {}

    out["canonical_event_id"] = (
        e.get("canonical_event_id")
        or canonical_compact.get("event_id")
        or out.get("canonical_event_id")
        or ""
    )

    out["canonical"] = canonical_compact

    if "signal_score" in e:
        out["signal_score"] = e.get("signal_score")
    else:
        out.setdefault("signal_score", 0)

    if "noise_score" in e:
        out["noise_score"] = e.get("noise_score")
    else:
        out.setdefault("noise_score", 0)

    if "signal_reason" in e:
        out["signal_reason"] = e.get("signal_reason")
    else:
        out.setdefault("signal_reason", "")

    return out


# Phase 2.0: Policy/risk/explanation preservation wrapper.
# Every operations rebuild path that calls normalize_event() keeps the policy fields.
try:
    if "_sxdr_phase2_policy_normalize_wrapped" not in globals():
        _sxdr_phase2_policy_normalize_wrapped = True
        _sxdr_normalize_event_phase2_base = normalize_event

        def normalize_event(e: Dict[str, Any], inventory: Dict[str, Dict[str, Any]], ip_to_asset: Dict[str, str]) -> Dict[str, Any]:
            out = _sxdr_normalize_event_phase2_base(e, inventory, ip_to_asset)
            if not isinstance(out, dict):
                return out

            for k, default in {
                "policy_version": "",
                "classification": "",
                "risk_score": 0,
                "risk_level": "",
                "risk_factors": [],
                "policy_decision": "",
                "explanation_ar": "",
            }.items():
                v = e.get(k, default)
                if (v == default or v in ("", 0, [])) and out.get(k) not in ("", 0, [], None):
                    v = out.get(k)
                if isinstance(default, list) and not isinstance(v, list):
                    v = []
                out[k] = v

            return out
except Exception:
    pass

# Phase 2.3A: Case Decision + Response Matrix wrappers.
# Non-breaking: if the new engine fails, fallback to the previous functions.
try:
    from app.operations.case_decision_engine import (
        build_cases_v2 as _sxdr_build_cases_v2,
        build_response_items_v2 as _sxdr_build_response_items_v2,
    )

    if "_sxdr_phase2_3_case_wrapped" not in globals():
        _sxdr_phase2_3_case_wrapped = True
        _sxdr_build_cases_legacy_phase2_3 = build_cases
        _sxdr_build_response_items_legacy_phase2_3 = build_response_items

        def build_cases(groups: List[Dict[str, Any]], group_events: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
            legacy_cases = []
            try:
                legacy_cases = _sxdr_build_cases_legacy_phase2_3(groups, group_events)
            except Exception:
                legacy_cases = []

            try:
                return _sxdr_build_cases_v2(groups, group_events, legacy_cases=legacy_cases)
            except Exception as e:
                try:
                    logger.warning("Phase 2.3 case decision engine fallback: %s", e)
                except Exception:
                    pass
                return legacy_cases

        def build_response_items(cases: List[Dict[str, Any]], state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
            try:
                return _sxdr_build_response_items_v2(cases, state or read_state())
            except Exception as e:
                try:
                    logger.warning("Phase 2.3 response matrix fallback: %s", e)
                except Exception:
                    pass
                return _sxdr_build_response_items_legacy_phase2_3(cases, state)

except Exception as _sxdr_case_engine_error:
    try:
        logger.warning("Phase 2.3 case decision engine disabled: %s", _sxdr_case_engine_error)
    except Exception:
        pass

# Phase 6: Alert Hygiene + Case Admission Control.
# Goal:
# - Keep S-XDR TEST Suricata traffic visible as compressed network/lab context.
# - Do not promote lab/test HTTP/ICMP traffic into cases.
# - Preserve samples, counts, grouping, and reporting context.
try:
    if "_sxdr_phase6_hygiene_wrapped" not in globals():
        _sxdr_phase6_hygiene_wrapped = True

        import os as _sxdr_phase6_os

        _sxdr_phase6_original_build_alert_groups = globals().get("build_alert_groups")
        _sxdr_phase6_original_build_cases = globals().get("build_cases")

        def _sxdr_phase6_s(v, default=""):
            if v is None:
                return default
            try:
                text = str(v)
                return text if text else default
            except Exception:
                return default

        def _sxdr_phase6_n(v, default=0):
            try:
                return int(float(v))
            except Exception:
                return default

        def _sxdr_phase6_group_id(g):
            return _sxdr_phase6_s(
                g.get("group_id") or
                g.get("id") or
                g.get("aggregation_key")
            )

        def _sxdr_phase6_text(g):
            parts = [
                g.get("source"),
                g.get("rule"),
                g.get("original_rule"),
                g.get("title_ar"),
                g.get("explanation_ar"),
                g.get("event_category"),
                g.get("record_class"),
            ]
            return " ".join(_sxdr_phase6_s(x, "") for x in parts).lower()

        def _sxdr_phase6_is_lab_suricata_group(g):
            source = _sxdr_phase6_s(g.get("source"), "").lower()
            text = _sxdr_phase6_text(g)

            if source != "suricata":
                return False

            # Current lab/test rules that are flooding cases.
            if "s-xdr test:" in text:
                return True
            if "sxdr test:" in text:
                return True

            # Extra guard for explicit lab labels if introduced later.
            if "lab_signal" in text or "lab signal" in text:
                return True

            return False

        def _sxdr_phase6_downgrade_lab_group(g):
            if not isinstance(g, dict):
                return g

            original_risk = _sxdr_phase6_n(g.get("risk_score"), 0)
            original_class = _sxdr_phase6_s(g.get("classification"), "")

            g["_sxdr_phase6_hygiene"] = True
            g["is_lab_signal"] = True
            g["case_admission"] = "suppressed_lab_signal"
            g["classification"] = "lab_context"
            g["disposition"] = "context"
            g["record_class"] = "network_telemetry"
            g["event_category"] = "network_context"
            g["risk_level"] = "context"
            g["risk_score"] = min(original_risk if original_risk else 45, 45)
            g["severity"] = min(_sxdr_phase6_n(g.get("severity"), 0), 3)
            g["signal_score"] = min(_sxdr_phase6_n(g.get("signal_score"), 0), 35)
            g["noise_score"] = max(_sxdr_phase6_n(g.get("noise_score"), 0), 20)

            g["hygiene_reason_ar"] = (
                "تم إبقاء هذا التنبيه كسياق شبكة لأنه ناتج عن قاعدة اختبار S-XDR، "
                "ولا يفتح قضية تشغيلية مستقلة."
            )
            g["aggregation_reason_ar"] = (
                "تم تجميع حركة اختبار الشبكة في مجموعة واحدة مع حفظ العدّاد والعينات."
            )
            g["what_was_preserved_ar"] = (
                "تم حفظ المصدر، الأصل، عدد الأحداث، آخر ظهور، وعينات مختصرة للتحقق."
            )

            # Make the title operationally honest.
            rule = _sxdr_phase6_s(g.get("rule") or g.get("original_rule") or g.get("title_ar"))
            if "http" in rule.lower():
                g["title_ar"] = "سياق اختبار شبكة HTTP"
            elif "icmp" in rule.lower():
                g["title_ar"] = "سياق اختبار شبكة ICMP"
            else:
                g["title_ar"] = "سياق اختبار شبكة"

            # Preserve original values for audit/reporting.
            g["original_risk_score_before_hygiene"] = original_risk
            g["original_classification_before_hygiene"] = original_class

            samples = g.get("samples")
            if isinstance(samples, list):
                for sample in samples:
                    if isinstance(sample, dict):
                        sample["classification"] = "lab_context"
                        sample["case_admission"] = "suppressed_lab_signal"
                        sample["risk_score"] = min(_sxdr_phase6_n(sample.get("risk_score"), g["risk_score"]), 45)

            return g

        if callable(_sxdr_phase6_original_build_alert_groups):
            def build_alert_groups(*args, **kwargs):
                groups, group_events = _sxdr_phase6_original_build_alert_groups(*args, **kwargs)

                if not isinstance(groups, list):
                    return groups, group_events

                cleaned = []
                for g in groups:
                    if isinstance(g, dict) and _sxdr_phase6_is_lab_suricata_group(g):
                        cleaned.append(_sxdr_phase6_downgrade_lab_group(g))
                    else:
                        cleaned.append(g)

                return cleaned, group_events

        if callable(_sxdr_phase6_original_build_cases):
            def build_cases(groups, group_events=None, *args, **kwargs):
                include_lab_cases = _sxdr_phase6_os.environ.get("SXDR_INCLUDE_LAB_CASES", "0") == "1"

                if not include_lab_cases and isinstance(groups, list):
                    allowed = []
                    suppressed = []

                    for g in groups:
                        if isinstance(g, dict) and (
                            g.get("case_admission") == "suppressed_lab_signal" or
                            g.get("is_lab_signal") is True or
                            _sxdr_phase6_is_lab_suricata_group(g)
                        ):
                            suppressed.append(g)
                            continue
                        allowed.append(g)

                    if isinstance(group_events, dict):
                        allowed_ids = {
                            _sxdr_phase6_group_id(g)
                            for g in allowed
                            if _sxdr_phase6_group_id(g)
                        }
                        group_events = {
                            k: v for k, v in group_events.items()
                            if _sxdr_phase6_s(k) in allowed_ids
                        }

                    cases = _sxdr_phase6_original_build_cases(allowed, group_events, *args, **kwargs)

                    try:
                        globals().setdefault("_sxdr_phase6_last_hygiene", {})
                        globals()["_sxdr_phase6_last_hygiene"] = {
                            "suppressed_lab_groups": len(suppressed),
                            "case_groups_allowed": len(allowed),
                        }
                    except Exception:
                        pass

                    return cases

                return _sxdr_phase6_original_build_cases(groups, group_events, *args, **kwargs)

        try:
            logger.info("Phase 6 Alert Hygiene enabled: lab Suricata test traffic will not open cases")
        except Exception:
            pass

except Exception as _sxdr_phase6_error:
    try:
        logger.warning("Phase 6 Alert Hygiene disabled: %s", _sxdr_phase6_error)
    except Exception:
        pass

# Phase 10: Event-driven operations index refresh.
# لا نعيد بناء فهرس العمليات كل 30 ثانية بلا سبب.
# عند وصول أحداث جديدة إلى alert_history نضع dirty marker ثم نعيد بناء الفهرس فورًا
# مع debounce قصير لمنع الضغط عند وصول دفعات كثيرة بسرعة.
try:
    if "_sxdr_phase10_event_driven_wrapped" not in globals():
        _sxdr_phase10_event_driven_wrapped = True

        import os as _sxdr_p10_os
        import json as _sxdr_p10_json
        import logging as _sxdr_p10_logging
        import time as _sxdr_p10_time
        from datetime import datetime as _sxdr_p10_datetime, timezone as _sxdr_p10_timezone

        _sxdr_phase10_original_rebuild_index = globals().get("rebuild_index")
        _sxdr_p10_logger = _sxdr_p10_logging.getLogger("sxdr.operations")

        def _sxdr_p10_now():
            return _sxdr_p10_datetime.now(_sxdr_p10_timezone.utc).isoformat()

        def _sxdr_p10_path(name: str):
            try:
                return data_path(name)
            except Exception:
                from pathlib import Path as _P
                p = _P("/app/data") / name
                p.parent.mkdir(parents=True, exist_ok=True)
                return p

        def _sxdr_p10_read_json(path, default=None):
            try:
                if path.exists():
                    return _sxdr_p10_json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
            return default if default is not None else {}

        def _sxdr_p10_write_json(path, data):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_sxdr_p10_json.dumps(data, ensure_ascii=False, default=str), encoding="utf-8")

        def _sxdr_p10_lock_pid(lock_path) -> int:
            try:
                text = lock_path.read_text(encoding="utf-8").strip()
            except Exception:
                return 0
            if not text:
                return 0
            try:
                data = _sxdr_p10_json.loads(text)
                if isinstance(data, dict):
                    return int(data.get("pid") or 0)
            except Exception:
                pass
            try:
                return int(text)
            except Exception:
                return 0

        def _sxdr_p10_pid_alive(pid: int) -> bool:
            if pid <= 0:
                return False
            try:
                _sxdr_p10_os.kill(pid, 0)
                return True
            except PermissionError:
                return True
            except ProcessLookupError:
                return False
            except Exception:
                return False

        def _sxdr_p10_clear_stale_lock(lock_path, now_ts: float) -> bool:
            if not lock_path.exists():
                return True
            try:
                stale_seconds = max(30, int(_sxdr_p10_os.environ.get("SXDR_REBUILD_LOCK_STALE_SECONDS", "600")))
            except Exception:
                stale_seconds = 600
            try:
                lock_age = max(0.0, now_ts - float(lock_path.stat().st_mtime))
            except Exception:
                lock_age = stale_seconds + 1
            pid = _sxdr_p10_lock_pid(lock_path)
            stale = lock_age > stale_seconds or not _sxdr_p10_pid_alive(pid)
            if not stale:
                return False
            try:
                lock_path.unlink(missing_ok=True)
                _sxdr_p10_logger.warning(
                    "stale refresh lock cleared | path=%s pid=%s age_seconds=%s stale_after=%s",
                    lock_path,
                    pid or "",
                    int(lock_age),
                    stale_seconds,
                )
                return True
            except Exception as exc:
                _sxdr_p10_logger.warning(
                    "stale refresh lock clear failed | path=%s pid=%s age_seconds=%s error=%s",
                    lock_path,
                    pid or "",
                    int(lock_age),
                    exc,
                )
                return False

        def mark_operations_index_dirty(reason: str = "new_events", written: int = 0) -> dict:
            path = _sxdr_p10_path("operations_index_dirty.json")
            payload = {
                "dirty": True,
                "reason": reason,
                "written": written,
                "marked_at": _sxdr_p10_now(),
            }
            _sxdr_p10_write_json(path, payload)
            return payload

        def operations_index_refresh_state() -> dict:
            dirty_path = _sxdr_p10_path("operations_index_dirty.json")
            last_path = _sxdr_p10_path("operations_index_last_event_rebuild.json")
            index_path = _sxdr_p10_path(INDEX_FILE if "INDEX_FILE" in globals() else "operations_standard_index.json")
            return {
                "type": "operations_index_refresh_state",
                "mode": "event_driven",
                "dirty": dirty_path.exists(),
                "dirty_marker": _sxdr_p10_read_json(dirty_path, {}),
                "last_event_rebuild": _sxdr_p10_read_json(last_path, {}),
                "index_exists": index_path.exists(),
                "index_mtime": _sxdr_p10_datetime.fromtimestamp(index_path.stat().st_mtime, _sxdr_p10_timezone.utc).isoformat() if index_path.exists() else "",
                "note_ar": "يتم تحديث الفهرس عند وصول أحداث جديدة، وليس كل 30 ثانية بلا سبب.",
            }

        def rebuild_index_event_driven(period: str = "7d", limit: int = 25000, reason: str = "new_events", min_interval_seconds = None) -> dict:
            if min_interval_seconds is None:
                try:
                    min_interval_seconds = int(_sxdr_p10_os.environ.get("SXDR_EVENT_REBUILD_DEBOUNCE_SECONDS", "3"))
                except Exception:
                    min_interval_seconds = 3
            if reason == "fingerprint_changed":
                min_interval_seconds = 0

            dirty_path = _sxdr_p10_path("operations_index_dirty.json")
            last_path = _sxdr_p10_path("operations_index_last_event_rebuild.json")
            lock_path = _sxdr_p10_path("operations_index_rebuild.lock")
            index_path = _sxdr_p10_path(INDEX_FILE if "INDEX_FILE" in globals() else "operations_standard_index.json")

            last = _sxdr_p10_read_json(last_path, {})
            now_ts = _sxdr_p10_time.time()
            last_ts = float(last.get("ts", 0) or 0)

            if reason != "fingerprint_changed" and not dirty_path.exists() and index_path.exists():
                idx = read_index() if "read_index" in globals() else None
                if isinstance(idx, dict):
                    idx["_refresh"] = {
                        "mode": "event_driven",
                        "skipped": True,
                        "reason": "not_dirty",
                        "message_ar": "لا توجد أحداث جديدة، لذلك لم يتم إعادة بناء الفهرس.",
                    }
                    return idx

            if now_ts - last_ts < min_interval_seconds:
                state = operations_index_refresh_state()
                state.update({
                    "skipped": True,
                    "reason": "debounce",
                    "message_ar": f"تم تأجيل إعادة البناء لأن آخر تحديث كان قبل أقل من {min_interval_seconds} ثوانٍ.",
                })
                return state

            try:
                fd = _sxdr_p10_os.open(str(lock_path), _sxdr_p10_os.O_CREAT | _sxdr_p10_os.O_EXCL | _sxdr_p10_os.O_WRONLY)
                lock_payload = {
                    "pid": _sxdr_p10_os.getpid(),
                    "created_at": _sxdr_p10_now(),
                    "reason": reason,
                    "period": period,
                }
                _sxdr_p10_os.write(fd, _sxdr_p10_json.dumps(lock_payload, ensure_ascii=False).encode())
                _sxdr_p10_os.close(fd)
            except FileExistsError:
                if _sxdr_p10_clear_stale_lock(lock_path, now_ts):
                    try:
                        fd = _sxdr_p10_os.open(str(lock_path), _sxdr_p10_os.O_CREAT | _sxdr_p10_os.O_EXCL | _sxdr_p10_os.O_WRONLY)
                        lock_payload = {
                            "pid": _sxdr_p10_os.getpid(),
                            "created_at": _sxdr_p10_now(),
                            "reason": reason,
                            "period": period,
                            "recovered_from_stale": True,
                        }
                        _sxdr_p10_os.write(fd, _sxdr_p10_json.dumps(lock_payload, ensure_ascii=False).encode())
                        _sxdr_p10_os.close(fd)
                    except FileExistsError:
                        state = operations_index_refresh_state()
                        state.update({
                            "skipped": True,
                            "reason": "already_running",
                            "message_ar": "يوجد تحديث فهرس قيد التنفيذ بالفعل.",
                        })
                        return state
                else:
                    state = operations_index_refresh_state()
                    state.update({
                        "skipped": True,
                        "reason": "already_running",
                        "message_ar": "يوجد تحديث فهرس قيد التنفيذ بالفعل.",
                    })
                    return state

            try:
                if not callable(_sxdr_phase10_original_rebuild_index):
                    raise RuntimeError("original rebuild_index is not callable")

                result = _sxdr_phase10_original_rebuild_index(period=period, limit=limit)
                refresh_meta = result.get("_refresh", {}) if isinstance(result, dict) else {}
                refresh_skipped = bool(refresh_meta.get("skipped")) or refresh_meta.get("mode") == "last_good_index"
                refresh_success = (
                    isinstance(result, dict)
                    and result.get("type") == "operations_standard_index"
                    and isinstance(result.get("groups"), list)
                    and isinstance(result.get("events"), list)
                    and not refresh_skipped
                )
                if refresh_success:
                    result["_refresh"] = {
                        "mode": "event_driven",
                        "reason": reason,
                        "rebuilt_at": _sxdr_p10_now(),
                        "message_ar": "تم تحديث فهرس العمليات فور وصول أحداث جديدة.",
                    }

                if refresh_success:
                    last_payload = {
                        "ts": now_ts,
                        "rebuilt_at": _sxdr_p10_now(),
                        "reason": reason,
                        "period": period,
                        "limit": limit,
                        "raw_events_count": result.get("raw_events_count"),
                        "groups": len(result.get("groups") or []),
                        "cases": len(result.get("cases") or []),
                    }
                    _sxdr_p10_write_json(last_path, last_payload)
                    try:
                        dirty_path.unlink(missing_ok=True)
                    except Exception:
                        pass
                return result
            finally:
                try:
                    lock_path.unlink(missing_ok=True)
                except Exception:
                    pass

        def rebuild_index(period: str = "7d", limit: int = 25000, force: bool = False, reason: str = "") -> dict:
            dirty_path = _sxdr_p10_path("operations_index_dirty.json")
            index_path = _sxdr_p10_path(INDEX_FILE if "INDEX_FILE" in globals() else "operations_standard_index.json")
            fingerprint_changed = False
            try:
                idx_for_fp = read_index() if "read_index" in globals() else None
                current_fp = projection_input_fingerprint(period_days(period)) if "projection_input_fingerprint" in globals() else ""
                fingerprint_changed = isinstance(idx_for_fp, dict) and bool(current_fp) and idx_for_fp.get("projection_input_fingerprint") != current_fp
            except Exception:
                fingerprint_changed = False

            if force or dirty_path.exists() or fingerprint_changed or not index_path.exists():
                return rebuild_index_event_driven(period=period, limit=limit, reason=reason or ("manual_force" if force else ("fingerprint_changed" if fingerprint_changed else "dirty_or_missing")))

            idx = read_index() if "read_index" in globals() else None
            if isinstance(idx, dict):
                idx["_refresh"] = {
                    "mode": "event_driven",
                    "skipped": True,
                    "reason": "not_dirty",
                    "message_ar": "لا توجد أحداث جديدة، لذلك تم استخدام الفهرس الحالي بدل إعادة البناء كل 30 ثانية.",
                }
                return idx

            return _sxdr_phase10_original_rebuild_index(period=period, limit=limit)

        try:
            logger.info("Phase 10 event-driven operations index refresh enabled")
        except Exception:
            pass

except Exception as _sxdr_phase10_error:
    try:
        logger.warning("Phase 10 event-driven refresh disabled: %s", _sxdr_phase10_error)
    except Exception:
        pass
