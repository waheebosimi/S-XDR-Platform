from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

DATA_ROOT = Path(os.getenv("SXDR_DATA_DIR", "/app/data"))
HISTORY_DIR = DATA_ROOT / "alert_history"
IDENTITY_DIR = DATA_ROOT / "identity"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


def parse_time(value: Any) -> datetime:
    if not value:
        return datetime.fromtimestamp(0, tz=timezone.utc)
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except Exception:
        try:
            return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%S.%f%z")
        except Exception:
            return datetime.fromtimestamp(0, tz=timezone.utc)


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default
    return default


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def iter_history_records(limit_files: int = 14) -> Iterable[Dict[str, Any]]:
    if not HISTORY_DIR.exists():
        return []
    files = sorted(HISTORY_DIR.glob("alerts-*.jsonl"), reverse=True)[:limit_files]
    for file in files:
        try:
            with file.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            yield item
                    except Exception:
                        continue
        except Exception:
            continue


def load_identity_overrides() -> Dict[str, Dict[str, Any]]:
    raw = load_json(IDENTITY_DIR / "asset_overrides.json", {})
    if isinstance(raw, list):
        return {str(item.get("agent")): item for item in raw if isinstance(item, dict) and item.get("agent")}
    if isinstance(raw, dict):
        # support both {agent: profile} and {items:[...]}
        if isinstance(raw.get("items"), list):
            return {str(item.get("agent")): item for item in raw["items"] if isinstance(item, dict) and item.get("agent")}
        return {str(k): v for k, v in raw.items() if isinstance(v, dict)}
    return {}


def build_ip_to_asset() -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    overrides = load_identity_overrides()
    for agent, profile in overrides.items():
        for ip in profile.get("ips") or profile.get("known_ips") or []:
            if ip:
                mapping[str(ip)] = str(agent)
    # derive from history Wazuh agent IPs when available
    for r in iter_history_records(limit_files=7):
        agent = safe_text(r.get("agent") or r.get("asset"))
        ip = safe_text(r.get("src_ip") or r.get("dest_ip") or "")
        raw = r.get("raw") if isinstance(r.get("raw"), dict) else {}
        wazuh_agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
        if wazuh_agent.get("name") and wazuh_agent.get("ip"):
            mapping[str(wazuh_agent.get("ip"))] = str(wazuh_agent.get("name"))
        if agent and not re.match(r"^\d+\.\d+\.\d+\.\d+$", agent):
            for key in ("src_ip", "dest_ip"):
                val = safe_text(r.get(key))
                if val and val not in mapping and r.get("source") == "wazuh":
                    mapping[val] = agent
    return mapping


def classify_ip(ip: str) -> str:
    try:
        obj = ip_address(ip)
        if obj.is_loopback:
            return "loopback"
        if obj.is_private:
            return "internal"
        if obj.is_multicast:
            return "multicast"
        return "external"
    except Exception:
        return "unknown"


def resolve_asset(value: Any, ip_to_asset: Optional[Dict[str, str]] = None) -> str:
    text = safe_text(value)
    if not text:
        return "غير محدد"
    mapping = ip_to_asset if ip_to_asset is not None else build_ip_to_asset()
    return mapping.get(text, text)


def normalized_records(limit_files: int = 14, asset: str | None = None, include_telemetry: bool = True) -> List[Dict[str, Any]]:
    ip_map = build_ip_to_asset()
    rows: List[Dict[str, Any]] = []
    for r in iter_history_records(limit_files=limit_files):
        item = dict(r)
        item_asset = resolve_asset(item.get("asset") or item.get("agent") or item.get("dest_ip") or item.get("src_ip"), ip_map)
        item["resolved_asset"] = item_asset
        item["asset"] = item_asset
        record_class = item.get("record_class")
        if not record_class:
            event_type = safe_text(item.get("event_type")).lower()
            src = safe_text(item.get("source")).lower()
            sev = int(item.get("severity") or 0)
            if src == "suricata" and event_type in {"dns", "flow", "http", "tls"} and sev <= 1:
                record_class = "network_telemetry"
            elif src == "suricata":
                record_class = "security_alert"
            elif sev >= 5:
                record_class = "host_alert"
            else:
                record_class = "host_event"
            item["record_class"] = record_class
        if not include_telemetry and item.get("record_class") == "network_telemetry":
            continue
        if asset and item_asset != asset and safe_text(r.get("asset")) != asset and safe_text(r.get("agent")) != asset:
            continue
        rows.append(item)
    rows.sort(key=lambda x: parse_time(x.get("timestamp") or x.get("ingested_at")), reverse=True)
    return rows


def group_by_asset(records: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for r in records:
        out.setdefault(safe_text(r.get("asset"), "غير محدد"), []).append(r)
    return out


def external_ips(records: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for r in records:
        for key in ("src_ip", "dest_ip"):
            ip = safe_text(r.get(key))
            if classify_ip(ip) == "external":
                counts[ip] = counts.get(ip, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))


def top_values(records: List[Dict[str, Any]], key: str, limit: int = 10) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for r in records:
        v = safe_text(r.get(key), "غير محدد")
        counts[v] = counts.get(v, 0) + 1
    return [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]]
