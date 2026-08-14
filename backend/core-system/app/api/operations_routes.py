from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
import ipaddress
import json
from copy import deepcopy
from time import time

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from app.api.auth_deps import actor_from_user, require_permission

try:
    from app.operations import stabilizer_engine as st
except Exception:
    st = None

try:
    from app.operations import canonical_engine as ce
except Exception:
    ce = None

router = APIRouter(tags=["operations-canonical"])

# Short in-process cache for heavy list endpoints. Safe for demo/runtime stability;
# detail endpoints still fetch full data on demand.
_CASES_LIST_CACHE: Dict[str, Any] = {"key": "", "expires": 0.0, "data": None}
_CASES_LIST_CACHE_TTL_SECONDS = 15

# Phase 03 performance cache: short TTL for expensive operations views.
# It speeds repeated UI opens without changing the data model or execution behavior.
_OPS_VIEW_CACHE: Dict[str, Dict[str, Any]] = {}
_OPS_LAST_GOOD_CACHE: Dict[str, Any] = {}
_OPS_VIEW_CACHE_DEFAULT_TTL = 10
_LIVE_EVENT_CACHE: Dict[str, float] = {}
_WAZUH_AGENT_INVENTORY_CACHE: Dict[str, Any] = {"expires": 0.0, "items": []}
_REGISTERED_ENDPOINT_NAMES_CACHE: Dict[str, Any] = {"expires": 0.0, "names": None}


def _sxdr_perf_cache_get(key: str) -> Any:
    row = _OPS_VIEW_CACHE.get(key)
    now = time()
    if not row or float(row.get("expires") or 0) <= now:
        if row:
            _OPS_VIEW_CACHE.pop(key, None)
        return None
    data = deepcopy(row.get("data"))
    if isinstance(data, dict):
        meta = dict(data.get("cache") or {})
        meta["performance_cache"] = "hit"
        meta["performance_key"] = key
        data["cache"] = meta
    return data


def _sxdr_perf_cache_set(key: str, data: Any, ttl: int = _OPS_VIEW_CACHE_DEFAULT_TTL) -> Any:
    if data is None:
        return data
    _OPS_VIEW_CACHE[key] = {"expires": time() + max(1, int(ttl or _OPS_VIEW_CACHE_DEFAULT_TTL)), "data": deepcopy(data)}
    if isinstance(data, dict):
        out = dict(data)
        meta = dict(out.get("cache") or {})
        meta["performance_cache"] = "store"
        meta["performance_key"] = key
        out["cache"] = meta
        return out
    return data


def _sxdr_last_good_get(key: str) -> Any:
    data = deepcopy(_OPS_LAST_GOOD_CACHE.get(key))
    if isinstance(data, dict):
        meta = dict(data.get("cache") or {})
        meta["last_good"] = True
        meta["performance_key"] = key
        data["cache"] = meta
    return data


def _sxdr_last_good_set(key: str, data: Any) -> Any:
    if isinstance(data, dict):
        _OPS_LAST_GOOD_CACHE[key] = deepcopy(data)
    return data


def _sxdr_perf_cache_clear(prefix: str = "") -> None:
    if not prefix:
        _OPS_VIEW_CACHE.clear()
        return
    for key in list(_OPS_VIEW_CACHE.keys()):
        if key.startswith(prefix):
            _OPS_VIEW_CACHE.pop(key, None)


def _sxdr_read_setting_section(name: str) -> Dict[str, Any]:
    from pathlib import Path
    import os

    candidates = [
        Path(os.getenv("SXDR_SETTINGS_DIR", "/app/data/settings")) / f"{name}.json",
        Path("/app/data/settings") / f"{name}.json",
        Path("data/settings") / f"{name}.json",
        Path("backend/core-system/data/settings") / f"{name}.json",
    ]
    for fp in candidates:
        if not fp.exists():
            continue
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                inner = data.get("settings")
                return inner if isinstance(inner, dict) else data
        except Exception:
            continue
    return {}


def _sxdr_perf_setting_int(key: str, default: int) -> int:
    try:
        return max(0, int(float(_sxdr_read_setting_section("performance").get(key, default))))
    except Exception:
        return default


def _sxdr_clamp_limit(value: Any, default: int, max_value: int) -> int:
    try:
        n_value = int(value)
    except Exception:
        n_value = default
    return max(1, min(n_value, max_value))


def _sxdr_refresh_operations_projection(period: str = "7d") -> Dict[str, Any]:
    if st is None or not hasattr(st, "get_index"):
        return {}
    try:
        result = st.get_index(period=period)
        if isinstance(result, tuple) and len(result) >= 2 and isinstance(result[1], dict):
            meta = result[1]
            if str(meta.get("status") or "").endswith("rebuilt"):
                _sxdr_perf_cache_clear("operations_cases:")
            return meta
    except Exception:
        return {}
    return {}


def _sxdr_publish_live(kind: str, payload: Dict[str, Any] | None = None) -> None:
    try:
        from app.main import get_context
        from app.realtime.event_bus import LiveEventBus
        LiveEventBus(get_context().store).publish(kind, payload or {})
    except Exception:
        pass


def _sxdr_publish_live_once(kind: str, key: str, payload: Dict[str, Any] | None = None, ttl: int = 20) -> None:
    now = time()
    cache_key = f"{kind}:{key}"
    for old_key, ts in list(_LIVE_EVENT_CACHE.items()):
        if now - ts > 300:
            _LIVE_EVENT_CACHE.pop(old_key, None)
    if now - float(_LIVE_EVENT_CACHE.get(cache_key) or 0) < max(1, ttl):
        return
    _LIVE_EVENT_CACHE[cache_key] = now
    _sxdr_publish_live(kind, payload)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def s(value: Any, default: str = "") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, list):
        return ",".join(str(x) for x in value)
    return str(value)


def n(value: Any) -> int:
    try:
        return int(float(value))
    except Exception:
        return 0


def _sxdr_is_public_ip(value: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except Exception:
        return False


def _sxdr_ip_kind(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return "empty"
    try:
        ip = ipaddress.ip_address(text)
    except Exception:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if ip.version == 4:
        parts = [int(x) for x in text.split(".")]
        if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31) or (parts[0] == 192 and parts[1] == 168):
            return "internal"
        return "external"
    return "internal" if ip.is_private else "external"


def _sxdr_is_system_component(value: Any) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return False
    if text in {"wazuh.manager", "wazuh-manager", "wazuh_manager", "manager", "infra", "infrastructure"}:
        return True
    return text.startswith(("infra-", "system-", "wazuh.manager."))


def _sxdr_skip_asset_value(value: Any) -> bool:
    return _sxdr_ip_kind(value) in {"loopback", "link_local", "multicast", "unspecified"} or _sxdr_is_system_component(value)


def _sxdr_identity_ip_map() -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        from app.identity.overrides import list_assets
        for item in list_assets():
            if not isinstance(item, dict):
                continue
            agent = str(item.get("agent") or "").strip()
            if not agent:
                continue
            for ip in item.get("ips") or []:
                clean_ip = str(ip or "").strip()
                if clean_ip:
                    out[clean_ip] = agent
    except Exception:
        pass

    try:
        idx = call(st, "read_index", default=None)
        inventory = idx.get("inventory") if isinstance(idx, dict) else []
        if isinstance(inventory, list):
            for asset in inventory:
                if not isinstance(asset, dict):
                    continue
                name = str(asset.get("name") or "").strip()
                if not name:
                    continue
                for ip in asset.get("known_ips") or []:
                    clean_ip = str(ip or "").strip()
                    if clean_ip:
                        out.setdefault(clean_ip, name)
    except Exception:
        pass
    return out


def _sxdr_endpoint_internal_ip(row: Dict[str, Any]) -> str:
    direction = str(row.get("direction") or row.get("flow_direction") or row.get("flow.direction") or "").lower()
    src_values = []
    dst_values = []
    if isinstance(row.get("src_ips"), list):
        src_values.extend(row.get("src_ips") or [])
    if isinstance(row.get("dest_ips"), list):
        dst_values.extend(row.get("dest_ips") or [])
    src_values.append(row.get("src_ip"))
    dst_values.append(row.get("dest_ip"))
    src = next((str(x).strip() for x in src_values if str(x or "").strip()), "")
    dst = next((str(x).strip() for x in dst_values if str(x or "").strip()), "")
    if direction == "to_client" and _sxdr_ip_kind(dst) == "internal":
        return dst
    if direction == "to_server" and _sxdr_ip_kind(src) == "internal":
        return src
    if _sxdr_ip_kind(src) == "internal" and _sxdr_ip_kind(dst) == "external":
        return src
    if _sxdr_ip_kind(dst) == "internal" and _sxdr_ip_kind(src) == "external":
        return dst
    current = str(row.get("internal_ip") or "").strip()
    return current if _sxdr_ip_kind(current) == "internal" else ""


def _sxdr_event_time_value(row: Dict[str, Any]) -> str:
    for key in ("updated_at", "last_seen", "first_seen", "timestamp", "time", "generated_at", "executed_at", "created_at"):
        value = row.get(key)
        if value:
            return str(value)
    return ""


def _sxdr_period_start(period: str = "7d"):
    try:
        from datetime import datetime as _dt, timedelta as _td, timezone as _tz
        return _dt.now(_tz.utc) - _td(days=period_days(period))
    except Exception:
        return None


def _sxdr_parse_dt(value: Any):
    try:
        if not value:
            return None
        text = str(value).replace("Z", "+00:00")
        if text.endswith("+0000"):
            text = text[:-5] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _sxdr_in_period(row: Dict[str, Any], period: str = "7d") -> bool:
    start = _sxdr_period_start(period)
    if not start:
        return True
    dt = _sxdr_parse_dt(_sxdr_event_time_value(row))
    if not dt:
        return True
    return dt >= start


def _sxdr_data_roots() -> List[Any]:
    from pathlib import Path as _Path
    roots = [
        _Path("/app/data"),
        _Path("data"),
        _Path("core-system/data"),
        _Path("backend/core-system/data"),
    ]
    return roots


def _sxdr_json_file_candidates(filename: str, include_archives: bool = False) -> List[Any]:
    candidates = []
    for root in _sxdr_data_roots():
        candidates.append(root / filename)
        if include_archives:
            try:
                candidates.extend(sorted(root.glob(f"archive*/{filename}"), key=lambda p: p.stat().st_mtime, reverse=True))
            except Exception:
                pass
    seen = set()
    out = []
    for fp in candidates:
        try:
            key = str(fp.resolve()) if fp.exists() else str(fp)
        except Exception:
            key = str(fp)
        if key in seen:
            continue
        seen.add(key)
        out.append(fp)
    return out


def _sxdr_read_json_doc(fp: Any) -> Dict[str, Any]:
    try:
        if fp.exists():
            data = json.loads(fp.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}
    return {}


def _sxdr_historical_index_payloads(period: str = "7d") -> List[Dict[str, Any]]:
    payloads = []
    start = _sxdr_period_start(period)
    current_files = [fp for fp in _sxdr_json_file_candidates("operations_standard_index.json", include_archives=False) if fp.exists()]
    archive_files = _sxdr_json_file_candidates("operations_standard_index.json", include_archives=True)
    archive_files = [fp for fp in archive_files if fp not in current_files]
    for fp in current_files + ([] if current_files else archive_files):
        try:
            if start and fp.exists():
                mtime = datetime.fromtimestamp(fp.stat().st_mtime, timezone.utc)
                if mtime < start:
                    continue
        except Exception:
            pass
        data = _sxdr_read_json_doc(fp)
        if not data:
            continue
        if _sxdr_in_period({"generated_at": data.get("generated_at")}, period):
            payloads.append(data)
    return payloads


def _sxdr_response_state_rows(period: str = "7d") -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for fp in _sxdr_json_file_candidates("operations_response_state.json", include_archives=False):
        data = _sxdr_read_json_doc(fp)
        decisions = data.get("decisions") if isinstance(data.get("decisions"), dict) else {}
        for item in decisions.values():
            if isinstance(item, dict) and item.get("asset") and _sxdr_in_period(item, period):
                rows.append(item)
    for fp in _sxdr_json_file_candidates("response_execution_proofs.jsonl", include_archives=False):
        try:
            if not fp.exists():
                continue
            for line in fp.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                proof = rec.get("proof") if isinstance(rec, dict) else {}
                if isinstance(proof, dict) and proof.get("asset") and _sxdr_in_period(proof, period):
                    rows.append(proof)
        except Exception:
            continue
    return rows


def _sxdr_wazuh_agent_inventory(period: str = "7d") -> List[Dict[str, Any]]:
    now = time()
    if float(_WAZUH_AGENT_INVENTORY_CACHE.get("expires") or 0) > now:
        cached = _WAZUH_AGENT_INVENTORY_CACHE.get("items")
        return deepcopy(cached) if isinstance(cached, list) else []

    agents: Dict[str, Dict[str, Any]] = {}

    def add_agent(raw: Dict[str, Any], source: str) -> None:
        if not isinstance(raw, dict):
            return
        name = str(raw.get("name") or raw.get("agent") or raw.get("hostname") or raw.get("id") or "").strip()
        if not name or _sxdr_skip_asset_value(name):
            return
        if _sxdr_ip_kind(name) != "invalid":
            return
        key = str(raw.get("id") or raw.get("agent_id") or name).strip() or name
        item = agents.setdefault(key, {"name": name, "sources": []})
        item["name"] = str(raw.get("name") or item.get("name") or name)
        item["id"] = str(raw.get("id") or raw.get("agent_id") or item.get("id") or "").strip()
        ip = str(raw.get("ip") or raw.get("agent_ip") or raw.get("address") or "").strip()
        if ip and ip not in {"any", "127.0.0.1", "::1"}:
            item["ip"] = ip
        item["status"] = raw.get("status") or raw.get("connection_status") or item.get("status") or ""
        item["lastKeepAlive"] = raw.get("lastKeepAlive") or raw.get("last_keepalive") or raw.get("last_seen") or item.get("lastKeepAlive") or ""
        if raw.get("version"):
            item["version"] = raw.get("version")
        if source not in item["sources"]:
            item["sources"].append(source)

    try:
        from app.operations.standards_engine import wazuh_get
        ok, res = wazuh_get("/agents?limit=500")
        if ok and isinstance(res, dict):
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            inner = data.get("data") if isinstance(data.get("data"), dict) else data
            affected = inner.get("affected_items") if isinstance(inner, dict) else []
            for agent in affected or []:
                add_agent(agent, "wazuh_agent_inventory")
    except Exception:
        pass

    for fp in _sxdr_json_file_candidates("active_response/active_response_audit.jsonl", include_archives=False):
        try:
            if not fp.exists():
                continue
            for line in fp.read_text(encoding="utf-8").splitlines()[-300:]:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                readiness = ((rec.get("proof") or {}).get("readiness") or {}) if isinstance(rec, dict) else {}
                agent = readiness.get("agent") if isinstance(readiness, dict) else None
                if isinstance(agent, dict):
                    add_agent(agent, "wazuh_agent_inventory")
        except Exception:
            continue

    for row in _sxdr_response_state_rows(period=period):
        inv = row.get("inventory") if isinstance(row.get("inventory"), dict) else {}
        name = str(inv.get("name") or row.get("asset") or "").strip()
        if not name:
            continue
        agent_ids = inv.get("agent_ids") if isinstance(inv.get("agent_ids"), list) else []
        ips = inv.get("known_ips") if isinstance(inv.get("known_ips"), list) else []
        add_agent({
            "id": agent_ids[0] if agent_ids else "",
            "name": name,
            "ip": ips[0] if ips else "",
            "status": inv.get("status") or "",
            "lastKeepAlive": inv.get("last_seen") or row.get("updated_at") or row.get("executed_at") or "",
        }, "wazuh_agent_inventory")

    items = list(agents.values())
    _WAZUH_AGENT_INVENTORY_CACHE["items"] = deepcopy(items)
    _WAZUH_AGENT_INVENTORY_CACHE["expires"] = now + 30
    return items


def _sxdr_watchlist_asset_values() -> set[str]:
    values: set[str] = set()
    for fp in _sxdr_json_file_candidates("governance/watchlist_registry.json", include_archives=False):
        data = _sxdr_read_json_doc(fp)
        rows = data.get("items") if isinstance(data.get("items"), list) else []
        for item in rows:
            if not isinstance(item, dict):
                continue
            if item.get("active") is False:
                continue
            value = str(item.get("target_value") or item.get("value") or item.get("asset") or "").strip()
            if value:
                values.add(value)
    return values


def _sxdr_registry_file_snapshot() -> Dict[str, Any]:
    for fp in _sxdr_json_file_candidates("operations_case_registry.json", include_archives=False):
        data = _sxdr_read_json_doc(fp)
        if data:
            return data
    return {}


def _sxdr_historical_case_rows(period: str = "7d", limit: int = 300) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for payload in _sxdr_historical_index_payloads(period=period):
        for item in payload.get("cases") or []:
            if isinstance(item, dict) and _sxdr_in_period(item, period):
                row = dict(item)
                row.setdefault("source", "historical_index")
                out.append(row)
    for item in _sxdr_response_state_rows(period=period):
        cid = str(item.get("case_id") or "").strip()
        asset = str(item.get("asset") or "").strip()
        if not cid or not asset:
            continue
        out.append({
            "id": cid,
            "case_id": cid,
            "asset": asset,
            "title_ar": f"قضية مرتبطة بـ {asset}",
            "status": "in_review",
            "risk_score": int(item.get("risk") or 60),
            "readiness_score": 70,
            "confidence_score": 60,
            "evidence_count": 1,
            "updated_at": item.get("updated_at") or item.get("executed_at") or item.get("created_at") or now_iso(),
            "effective_sources": ["response_history"],
            "recommended_responses": [],
            "source": "response_history",
        })
    out.sort(key=lambda x: _sxdr_event_time_value(x), reverse=True)
    return out[:limit]


def _sxdr_apply_known_internal_identity(row: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(row, dict):
        return row
    out = dict(row)
    ip_map = _sxdr_identity_ip_map()
    ip = _sxdr_endpoint_internal_ip(out)
    if ip:
        agent = ip_map.get(ip, "")
        if agent and _sxdr_ip_kind(agent) == "invalid":
            out["asset_display"] = agent
            out["internal_asset"] = agent
            out["internal_ip"] = ip
            out["asset_kind"] = "internal_ip_mapped"
            out["identity_mapped"] = True
            if str(out.get("asset") or "").strip() == ip:
                out["asset"] = agent
            if str(out.get("target") or "").strip() == ip:
                out["target"] = agent
            return out
        out["internal_ip"] = ip
        if _sxdr_ip_kind(str(out.get("asset_display") or "")) == "internal" or not str(out.get("asset_display") or "").strip():
            out["asset_display"] = ip
        if str(out.get("asset_kind") or "") == "internal_ip_mapped" and _sxdr_ip_kind(str(out.get("asset_display") or "")) != "invalid":
            out["asset_kind"] = "internal_ip"
            out["identity_mapped"] = False
        elif not out.get("asset_kind"):
            out["asset_kind"] = "internal_ip"
            out["identity_mapped"] = False
    else:
        if str(out.get("asset_kind") or "") == "internal_ip_mapped" and _sxdr_ip_kind(str(out.get("asset_display") or "")) != "invalid":
            out["asset_kind"] = "internal_ip"
            out["identity_mapped"] = False
    return out


def _sxdr_host_network_counts(row: Dict[str, Any]) -> tuple[int, int]:
    def count_any(*keys: str) -> int:
        for key in keys:
            value = row.get(key)
            if isinstance(value, list):
                return len(value)
            try:
                if int(value or 0) > 0:
                    return int(value or 0)
            except Exception:
                pass
        return 0

    host = count_any("host_groups", "host_evidence", "wazuh_groups")
    net = count_any("network_groups", "network_evidence", "suricata_groups")
    sources = {str(x).lower() for x in (row.get("sources") or row.get("effective_sources") or [])}
    source = str(row.get("source") or "").lower()
    if source == "wazuh" or "wazuh" in sources:
        host = max(host, 1)
    if source == "suricata" or "suricata" in sources:
        net = max(net, 1)
    return host, net


def _sxdr_identity_fields(row: Dict[str, Any]) -> Dict[str, Any]:
    asset = str(row.get("asset") or row.get("target") or row.get("raw_asset") or "").strip()
    target = str(row.get("target") or row.get("target_value") or "").strip()
    agent_id = row.get("agent_id") or row.get("agentId")
    agent_name = str(row.get("agent.name") or row.get("agent_name") or "").strip()
    source = str(row.get("source") or "").strip().lower()
    if source == "wazuh" and agent_name and not _sxdr_is_system_component(agent_name):
        value = agent_name
    else:
        value = asset or target
    is_external = bool(value and _sxdr_is_public_ip(value) and not agent_id)
    kind = "external_observable" if is_external else "internal_asset"
    out = {
        "asset_kind": kind,
        "target_type": kind,
        "asset_display": value or "unknown",
        "asset_label_ar": "مؤشر خارجي" if is_external else "أصل داخلي",
        "external_observable": value if is_external else None,
        "internal_asset": None if is_external else value,
    }
    if source == "wazuh":
        agent_ip = str(row.get("agent.ip") or row.get("agent_ip") or "").strip()
        if agent_ip:
            out["internal_ip"] = agent_ip
        if agent_id:
            out["agent_id"] = agent_id
    return out


def _sxdr_registered_endpoint_names() -> set[str]:
    now = time()
    cached = _REGISTERED_ENDPOINT_NAMES_CACHE.get("names")
    if isinstance(cached, set) and float(_REGISTERED_ENDPOINT_NAMES_CACHE.get("expires") or 0) > now:
        return set(cached)

    names = set()
    try:
        from app.identity.overrides import list_assets
        for item in list_assets():
            if not isinstance(item, dict):
                continue
            name = str(item.get("agent") or item.get("asset") or item.get("name") or "").strip()
            if name and not _sxdr_is_system_component(name):
                names.add(name.lower())
    except Exception:
        pass
    _REGISTERED_ENDPOINT_NAMES_CACHE["names"] = set(names)
    _REGISTERED_ENDPOINT_NAMES_CACHE["expires"] = now + 10
    return names


def _sxdr_first_agent_id(row: Dict[str, Any]) -> str:
    for key in ("agent_id", "agentId"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    ids = row.get("agent_ids")
    if isinstance(ids, list):
        for value in ids:
            text = str(value or "").strip()
            if text:
                return text
    wazuh_agent = row.get("wazuh_agent") if isinstance(row.get("wazuh_agent"), dict) else {}
    return str(wazuh_agent.get("id") or "").strip()


def normalize_ops_entity(row: Any) -> Any:
    if not isinstance(row, dict):
        return row
    out = dict(row)
    registered_names = _sxdr_registered_endpoint_names()

    raw_value = str(
        out.get("asset_display")
        or out.get("asset")
        or out.get("target")
        or out.get("target_value")
        or out.get("value")
        or out.get("display_name")
        or out.get("raw_asset")
        or ""
    ).strip()
    internal_ip = str(out.get("internal_ip") or "").strip()
    external_observable = str(out.get("external_observable") or "").strip()

    for key in ("asset", "target", "target_value", "value", "display_name", "asset_display"):
        if _sxdr_is_system_component(out.get(key)):
            out["is_system_component"] = True
            out["entity_group"] = "system_component"
            out["asset_kind"] = "system_component"
            out["target_type"] = "system_component"
            out["asset_display"] = str(out.get(key) or raw_value)
            out["internal_ip"] = ""
            out["external_observable"] = ""
            return out

    if external_observable:
        raw_value = external_observable
    elif _sxdr_ip_kind(raw_value) == "external":
        external_observable = raw_value
    elif not internal_ip and _sxdr_ip_kind(raw_value) == "internal":
        internal_ip = raw_value

    agent_id = _sxdr_first_agent_id(out)
    status = str(out.get("connection_status") or out.get("status") or "").strip()
    sources = {str(x).lower() for x in (out.get("sources") or []) if str(x or "").strip()}
    if out.get("source"):
        sources.add(str(out.get("source")).lower())
    has_wazuh_inventory = "wazuh_agent_inventory" in sources or bool(out.get("wazuh_agent"))
    identity_ip_map = _sxdr_identity_ip_map()
    mapped_agent = identity_ip_map.get(internal_ip or raw_value, "")
    if mapped_agent and not _sxdr_is_system_component(mapped_agent):
        raw_value = mapped_agent
        internal_ip = internal_ip or next((ip for ip, agent in identity_ip_map.items() if agent == mapped_agent), "")
        out["asset"] = mapped_agent
        out["asset_display"] = mapped_agent
        out["internal_asset"] = mapped_agent
        out["identity_mapped"] = True

    if external_observable:
        entity_group = "external_observable"
        asset_kind = "external_observable"
        display = external_observable
    elif internal_ip and not agent_id and not mapped_agent:
        entity_group = "internal_ip_unmapped"
        asset_kind = "internal_ip"
        display = internal_ip
    else:
        display = raw_value or internal_ip or "unknown"
        if agent_id and has_wazuh_inventory:
            entity_group = "managed_endpoint"
        elif display.lower() in registered_names or out.get("manual_override") or "identity_map" in sources or "manual" in sources:
            entity_group = "registered_endpoint"
        elif agent_id:
            entity_group = "managed_endpoint"
        else:
            entity_group = "custom_asset"
        asset_kind = "internal_asset"

    out["entity_group"] = entity_group
    out["asset_kind"] = asset_kind
    out["target_type"] = asset_kind
    out["asset_display"] = display
    out["internal_ip"] = internal_ip if asset_kind == "internal_ip" or internal_ip else ""
    out["external_observable"] = external_observable if entity_group == "external_observable" else ""
    out["is_system_component"] = False
    if agent_id:
        out["agent_id"] = agent_id
    if status:
        out["status"] = status
        out["connection_status"] = status
    elif entity_group == "registered_endpoint":
        out["status"] = "disconnected"
        out["connection_status"] = "disconnected"
    return out


def _sxdr_apply_entity_contract(value: Any, hide_system: bool = True) -> Any:
    if isinstance(value, list):
        rows = [normalize_ops_entity(x) for x in value]
        return [x for x in rows if not (hide_system and isinstance(x, dict) and x.get("is_system_component"))]
    if not isinstance(value, dict):
        return value

    out = normalize_ops_entity(value)
    for key in ("items", "groups", "alerts", "cases", "response", "decisions", "watchlist", "recent_alerts", "active_cases", "top_assets"):
        if isinstance(out.get(key), list):
            out[key] = _sxdr_apply_entity_contract(out.get(key), hide_system=hide_system)

    for key in ("alerts", "cases", "response"):
        if isinstance(out.get(key), dict):
            out[key] = _sxdr_apply_entity_contract(out.get(key), hide_system=hide_system)

    overview = out.get("overview")
    if isinstance(overview, dict) and isinstance(overview.get("top_assets"), list):
        overview = dict(overview)
        overview["top_assets"] = _sxdr_apply_entity_contract(overview.get("top_assets"), hide_system=hide_system)
        out["overview"] = overview

    summary = out.get("summary")
    if isinstance(summary, dict) and isinstance(summary.get("top_assets"), list):
        summary = dict(summary)
        summary["top_assets"] = _sxdr_apply_entity_contract(summary.get("top_assets"), hide_system=hide_system)
        out["summary"] = summary

    if isinstance(out.get("case"), dict):
        out["case"] = _sxdr_apply_entity_contract(out.get("case"), hide_system=hide_system)
    return out


def _sxdr_stabilize_alert_row(row: Any) -> Any:
    if not isinstance(row, dict):
        return row
    out = dict(row)
    agent_name = str(out.get("agent.name") or out.get("agent_name") or "").strip()
    if str(out.get("source") or "").lower() == "wazuh" and agent_name and not _sxdr_is_system_component(agent_name):
        current_display = str(out.get("asset_display") or out.get("asset") or "").strip()
        if not current_display or _sxdr_ip_kind(current_display) == "internal":
            out["asset"] = agent_name
            out["target"] = agent_name
            out["asset_display"] = agent_name
            out["asset_kind"] = "internal_asset"
            out["internal_asset"] = agent_name
        agent_ip = str(out.get("agent.ip") or out.get("agent_ip") or "").strip()
        if agent_ip:
            out["internal_ip"] = agent_ip
        agent_id = str(out.get("agent.id") or out.get("agent_id") or "").strip()
        if agent_id:
            out["agent_id"] = agent_id
    for k, v in _sxdr_identity_fields(out).items():
        if v is not None and out.get(k) in (None, ""):
            out[k] = v
    out = _sxdr_apply_known_internal_identity(out)
    host, net = _sxdr_host_network_counts(out)
    out["host_evidence_count"] = host
    out["network_evidence_count"] = net
    out["is_hybrid"] = bool(host > 0 and net > 0)
    return normalize_ops_entity(out)


def _sxdr_stabilize_case_row(row: Any) -> Any:
    if not isinstance(row, dict):
        return row
    out = dict(row)
    agent_name = str(out.get("agent.name") or out.get("agent_name") or "").strip()
    if str(out.get("source") or "").lower() == "wazuh" and agent_name and not _sxdr_is_system_component(agent_name):
        current_display = str(out.get("asset_display") or out.get("asset") or "").strip()
        if not current_display or _sxdr_ip_kind(current_display) == "internal":
            out["asset"] = agent_name
            out["target"] = agent_name
            out["asset_display"] = agent_name
            out["asset_kind"] = "internal_asset"
            out["internal_asset"] = agent_name
        agent_ip = str(out.get("agent.ip") or out.get("agent_ip") or "").strip()
        if agent_ip:
            out["internal_ip"] = agent_ip
        agent_id = str(out.get("agent.id") or out.get("agent_id") or "").strip()
        if agent_id:
            out["agent_id"] = agent_id
    for k, v in _sxdr_identity_fields(out).items():
        if v is not None and out.get(k) in (None, ""):
            out[k] = v
    out = _sxdr_apply_known_internal_identity(out)
    host, net = _sxdr_host_network_counts(out)
    out["host_groups"] = host
    out["network_groups"] = net
    out["is_hybrid"] = bool(host > 0 and net > 0)
    out["confidence_score"] = out.get("confidence_score") if out.get("confidence_score") is not None else 0
    out["readiness_score"] = out.get("readiness_score") if out.get("readiness_score") is not None else 0
    return normalize_ops_entity(out)


def _sxdr_is_weak_historical_case(row: Dict[str, Any]) -> bool:
    host, net = _sxdr_host_network_counts(row)
    risk = n(row.get("risk_score") or row.get("risk"))
    historical = bool(row.get("historical") or row.get("derived") or row.get("historical_case"))
    source = str(row.get("source") or row.get("case_source") or row.get("origin") or "").lower()
    if source in {"historical", "derived", "historical_index", "archive"}:
        historical = True
    return host == 0 and net == 0 and risk <= 60 and historical


def period_days(period: str) -> int:
    p = s(period, "7d").lower()
    if p in {"24h", "1d", "day"}:
        return 1
    if p in {"30d", "month"}:
        return 30
    if p in {"365d", "1y", "year"}:
        return 365
    return 7


def call(module: Any, name: str, *args: Any, default: Any = None, **kwargs: Any) -> Any:
    if module is None:
        return default
    fn = getattr(module, name, None)
    if not callable(fn):
        return default
    try:
        return fn(*args, **kwargs)
    except TypeError:
        try:
            return fn(*args)
        except Exception:
            return default
    except Exception:
        return default


def items(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        arr = value.get("items") or value.get("groups") or value.get("results") or []
        return [x for x in arr if isinstance(x, dict)] if isinstance(arr, list) else []
    return []


def _sxdr_ops_contract(payload: Any, kind: str = "generic") -> Any:
    try:
        from app.operations.contracts import enrich_payload
        return _sxdr_apply_entity_contract(enrich_payload(payload, kind=kind))
    except Exception:
        return _sxdr_apply_entity_contract(payload)


def _read_cases_light_index_payload() -> Dict[str, Any]:
    try:
        import json as _json
        from pathlib import Path as _Path
        for fp in [
            _Path("/app/data/operations_cases_list_index.json"),
            _Path("data/operations_cases_list_index.json"),
            _Path("core-system/data/operations_cases_list_index.json"),
        ]:
            if not fp.exists():
                continue
            data = _json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception as e:
        try:
            logger.warning("read cases light index failed: %s", e)
        except Exception:
            pass
    return {}


def _case_light_items() -> List[Dict[str, Any]]:
    payload = _read_cases_light_index_payload()
    rows = payload.get("items") or payload.get("cases") or []
    if not isinstance(rows, list):
        return []
    return [x for x in rows if isinstance(x, dict)]


def _case_light_by_id(case_id: str) -> Dict[str, Any]:
    target = str(case_id or "")
    if not target:
        return {}
    for c in _case_light_items():
        if str(c.get("id") or "") == target or str(c.get("case_id") or "") == target:
            return c
    return {}


def _case_link_map_from_light_index() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for c in _case_light_items():
        cid = str(c.get("case_id") or c.get("id") or "")
        if not cid:
            continue
        title = c.get("title_ar") or c.get("title")
        gids = c.get("group_ids") or c.get("alert_group_ids") or []
        if not isinstance(gids, list):
            gids = []
        for gid in gids:
            key = str(gid or "")
            if key:
                out[key] = {"case_id": cid, "case_title_ar": title, "case_asset": c.get("asset")}
    return out


def _case_identity_ok(case: Any) -> bool:
    if not isinstance(case, dict):
        return False
    return bool(case.get("id") or case.get("case_id")) and (
        bool(case.get("asset")) or case.get("risk_score") is not None or bool(case.get("title_ar"))
    )


def _merge_missing_case_fields(base: Dict[str, Any], fallback: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base or {})
    for k, v in (fallback or {}).items():
        if merged.get(k) in (None, "", [], {}):
            merged[k] = v
    return merged


def _hydrate_case_detail_from_light(case_id: str, period: str, current: Any = None) -> Dict[str, Any]:
    light = _case_light_by_id(case_id)
    if not light:
        return current if isinstance(current, dict) else {}

    data = current if isinstance(current, dict) else {}
    existing_case = data.get("case") if isinstance(data.get("case"), dict) else data if isinstance(data, dict) else {}
    case = _merge_missing_case_fields(existing_case, light)
    case["id"] = case.get("id") or light.get("id") or case_id
    case["case_id"] = case.get("case_id") or light.get("case_id") or case["id"]

    group_ids = case.get("group_ids") or light.get("group_ids") or light.get("alert_group_ids") or []
    if not isinstance(group_ids, list):
        group_ids = []
    group_id_set = {str(x) for x in group_ids if str(x or "")}

    groups = case.get("groups") if isinstance(case.get("groups"), list) else []
    if not groups and group_id_set:
        try:
            fallback_limit = min(800, max(200, len(group_id_set) * 40))
            all_alerts = items(alerts_payload(period=period, include_telemetry=False, limit=fallback_limit, compact=False))
            groups = [
                g for g in all_alerts
                if str(g.get("id") or g.get("group_id") or g.get("aggregation_key") or "") in group_id_set
            ]
        except Exception as e:
            try:
                logger.warning("hydrate case detail alert groups failed: %s", e)
            except Exception:
                pass
            groups = []

    host_groups = [g for g in groups if str(g.get("source") or "").lower() == "wazuh"]
    network_groups = [g for g in groups if str(g.get("source") or "").lower() == "suricata"]

    case["groups"] = groups
    case["host_groups"] = host_groups
    case["network_groups"] = network_groups
    case["group_ids"] = list(group_id_set or {str(g.get("id") or g.get("group_id") or "") for g in groups if (g.get("id") or g.get("group_id"))})
    case["effective_sources"] = case.get("effective_sources") or sorted({str(g.get("source") or "") for g in groups if g.get("source")})
    case["evidence_count"] = case.get("evidence_count") if case.get("evidence_count") is not None else sum(int(g.get("count") or g.get("event_count") or 1) for g in groups)
    case["confidence_score"] = case.get("confidence_score") if case.get("confidence_score") is not None else case.get("readiness_score") or 0
    case["risk_score"] = case.get("risk_score") if case.get("risk_score") is not None else 0
    case["recommended_responses"] = case.get("recommended_responses") if isinstance(case.get("recommended_responses"), list) else []
    case["possible_guarded_responses"] = case.get("possible_guarded_responses") if isinstance(case.get("possible_guarded_responses"), list) else []

    out = dict(data)
    out["type"] = out.get("type") or "operations_case_detail"
    out["case"] = case
    for k, v in case.items():
        out.setdefault(k, v)
    out["hydrated_from_light_index"] = True
    return out


def _compact_alert_item(alert: Dict[str, Any]) -> Dict[str, Any]:
    # UI-safe alert list row. Details remain in /operations/alerts/{group_id}/events.
    if not isinstance(alert, dict):
        return {}

    samples = alert.get("samples") if isinstance(alert.get("samples"), list) else []
    events = alert.get("events") if isinstance(alert.get("events"), list) else []
    sample_count = len(samples) or len(events)

    alert = normalize_ops_entity(_sxdr_stabilize_alert_row(alert))
    identity = _sxdr_identity_fields(alert)
    identity = {**identity, **{k: alert.get(k) for k in ("entity_group", "asset_kind", "target_type", "asset_display", "internal_ip", "external_observable", "is_system_component", "connection_status", "status", "agent_id")}}

    return {
        "id": alert.get("id") or alert.get("group_id") or alert.get("aggregation_key"),
        "group_id": alert.get("group_id") or alert.get("id"),
        "aggregation_key": alert.get("aggregation_key"),
        "title_ar": alert.get("title_ar") or alert.get("title") or alert.get("rule") or "تنبيه أمني",
        "rule": alert.get("rule"),
        "original_rule": alert.get("original_rule"),
        "source": alert.get("source"),
        "sources": alert.get("sources"),
        "asset": alert.get("asset"),
        "target": alert.get("target"),
        "asset_kind": identity.get("asset_kind"),
        "entity_group": identity.get("entity_group"),
        "target_type": identity.get("target_type"),
        "asset_display": identity.get("asset_display"),
        "internal_ip": identity.get("internal_ip"),
        "asset_label_ar": identity.get("asset_label_ar"),
        "external_observable": identity.get("external_observable"),
        "internal_asset": identity.get("internal_asset"),
        "is_system_component": identity.get("is_system_component"),
        "connection_status": identity.get("connection_status"),
        "status": identity.get("status"),
        "agent_id": identity.get("agent_id"),
        "classification": alert.get("classification"),
        "disposition": alert.get("disposition"),
        "event_category": alert.get("event_category"),
        "record_class": alert.get("record_class"),
        "severity": alert.get("severity"),
        "risk_score": alert.get("risk_score"),
        "risk_level": alert.get("risk_level"),
        "signal_score": alert.get("signal_score"),
        "noise_score": alert.get("noise_score"),
        "count": alert.get("count"),
        "event_count": alert.get("event_count") or alert.get("count") or sample_count,
        "sample_count": sample_count,
        "has_samples": sample_count > 0,
        "first_seen": alert.get("first_seen"),
        "last_seen": alert.get("last_seen"),
        "src_ips": alert.get("src_ips"),
        "dest_ips": alert.get("dest_ips"),
        "is_hybrid": alert.get("is_hybrid"),
        "host_evidence_count": alert.get("host_evidence_count"),
        "network_evidence_count": alert.get("network_evidence_count"),
        "mitre": alert.get("mitre"),
        "policy_decision": alert.get("policy_decision"),
        "aggregation_reason_ar": alert.get("aggregation_reason_ar"),
        "explanation_ar": alert.get("explanation_ar"),
        "what_was_preserved_ar": alert.get("what_was_preserved_ar"),
        "case_id": alert.get("case_id"),
        "has_case": bool(alert.get("case_id") or alert.get("has_case")),
    }


def normalize_alerts_payload(data: Any, period: str = "7d", limit: int = 300, compact: bool = False) -> Dict[str, Any]:
    if isinstance(data, dict):
        arr = [_sxdr_stabilize_alert_row(x) for x in items(data)[:limit]]

        if compact:
            case_links = _case_link_map_from_light_index()
            light_items = []
            for raw in arr:
                if not isinstance(raw, dict):
                    continue
                item = _compact_alert_item(raw)
                if not item.get("id"):
                    continue
                link = (
                    case_links.get(str(item.get("group_id") or ""))
                    or case_links.get(str(item.get("id") or ""))
                    or case_links.get(str(item.get("aggregation_key") or ""))
                )
                if link:
                    item.setdefault("case_id", link.get("case_id"))
                    item.setdefault("case_title_ar", link.get("case_title_ar"))
                    item["has_case"] = True
                else:
                    item["has_case"] = bool(item.get("case_id") or item.get("has_case"))
                light_items.append(item)

            return {
                "type": "operations_alerts",
                "period": data.get("period") or period,
                "view": data.get("view") or "primary",
                "generated_at": data.get("generated_at") or now_iso(),
                "cache": data.get("cache") if isinstance(data.get("cache"), dict) else {},
                "items": light_items,
                "total": data.get("total", len(light_items)),
                "summary": data.get("summary") if isinstance(data.get("summary"), dict) else {},
                "compact": True,
                "payload_mode": "backend-compact-alert-list",
                "note_ar": "قائمة تنبيهات خفيفة. تفاصيل الأحداث تُحمّل عند فتح التنبيه.",
            }

        data.setdefault("type", "operations_alerts")
        data["period"] = data.get("period") or period
        data["items"] = arr
        data["groups"] = [_sxdr_stabilize_alert_row(x) for x in (data.get("groups") or arr)]
        data["total"] = data.get("total", len(arr))
        return data

    return {"type": "operations_alerts", "period": period, "items": [], "groups": [], "total": 0}


def _sxdr_fast_alerts_payload_from_index(period: str = "7d", include_telemetry: bool = False, limit: int = 300, compact: bool = False, view: str = "primary") -> Dict[str, Any] | None:
    idx = call(st, "read_index", default=None)
    if not isinstance(idx, dict):
        return None

    mode = s(view, "primary").lower()
    if mode not in {"primary", "context", "all"}:
        mode = "primary"
    if include_telemetry and mode == "primary":
        mode = "all"

    primary = idx.get("groups") if isinstance(idx.get("groups"), list) else []
    context = idx.get("supporting_context_groups") if mode in {"context", "all"} and isinstance(idx.get("supporting_context_groups"), list) else []
    telemetry = idx.get("telemetry_groups") if mode == "all" and isinstance(idx.get("telemetry_groups"), list) else []
    groups = [*primary, *context, *telemetry]
    groups = sorted(groups, key=lambda g: (s(g.get("last_seen") or g.get("updated_at") or g.get("first_seen")), n(g.get("risk_score"))), reverse=True)

    generated = _sxdr_parse_dt(idx.get("generated_at"))
    age_ms = int((datetime.now(timezone.utc) - generated).total_seconds() * 1000) if generated else 0
    meta = {
        "status": "file-hit-current-fast",
        "stale_ok": True,
        "rebuild_skipped": True,
        "reason": "fast_read_no_rebuild",
        "age_ms": age_ms,
        "built_in_ms": n(idx.get("built_in_ms")),
        "target_ms": 300,
    }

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
    data = {"type": "operations_alerts", "period": period, "view": mode, "cache": meta, "items": groups[:limit], "groups": groups[:limit], "total": len(groups), "summary": summary}
    return normalize_alerts_payload(data, period=period, limit=limit, compact=compact)


def alerts_payload(period: str = "7d", include_telemetry: bool = False, limit: int = 300, compact: bool = False, view: str = "primary") -> Dict[str, Any]:
    data = call(st, "alerts", period=period, include_telemetry=include_telemetry, limit=limit, view=view, default=None)
    if data is None:
        data = call(st, "alerts", period=period, limit=limit, default=None)
    if data is None:
        data = call(
            ce,
            "canonical_alerts",
            days=period_days(period),
            include_telemetry=include_telemetry,
            limit=limit,
            default=None,
        )
    return normalize_alerts_payload(data, period=period, limit=limit, compact=compact)

def cases_payload(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    data = call(st, "cases", period=period, limit=limit, default=None)
    if data is None:
        data = call(st, "build_cases", period=period, limit=limit, default=None)
    if data is None:
        data = call(ce, "build_cases", days=period_days(period), limit=limit, default=None)

    if isinstance(data, dict):
        arr = items(data)[:limit]
        data.setdefault("generated_at", now_iso())
        data["items"] = arr
        data["total"] = data.get("total", len(arr))
        return data

    return {"generated_at": now_iso(), "items": [], "total": 0}


def snapshot_payload(period: str = "7d", limit: int = 120) -> Dict[str, Any]:
    data = call(st, "snapshot", period=period, limit=limit, default=None)
    if isinstance(data, dict):
        return data

    a = alerts_payload(period=period, limit=limit)
    c = cases_payload(period=period, limit=100)
    r = response_payload(period=period)
    alert_items = items(a)
    case_items = items(c)
    response_items = items(r)
    auto_items = [
        x for x in response_items
        if s(x.get("origin")).lower() == "auto" or s(x.get("reason")).lower() == "safe_auto_response_policy"
    ]
    auto_items.sort(key=lambda x: s(x.get("executed_at") or x.get("updated_at")), reverse=True)

    return {
        "type": "operations_snapshot",
        "period": period,
        "generated_at": now_iso(),
        "cache": {"status": "fallback", "target_ms": 300},
        "alerts": a,
        "cases": c,
        "response": r,
        "auto_responses": auto_items[:8],
        "latest_auto_responses": auto_items[:8],
        "summary": {
            "alert_groups": len(alert_items),
            "cases": len(case_items),
            "high_alert_groups": len([x for x in alert_items if n(x.get("severity")) >= 7]),
            "hybrid_cases": len([x for x in case_items if x.get("is_hybrid")]),
        },
    }



def _case_related_alerts(case_obj: Dict[str, Any], period: str = "7d", limit: int = 5000) -> List[Dict[str, Any]]:
    asset = s(case_obj.get("asset")).lower()
    group_ids = set(str(x) for x in (case_obj.get("group_ids") or []))
    alert_rows = items(alerts_payload(period=period, limit=limit))
    related: List[Dict[str, Any]] = []

    for alert in alert_rows:
        aid = s(alert.get("id") or alert.get("group_id"))
        a_asset = s(alert.get("asset") or alert.get("target")).lower()
        if group_ids and aid in group_ids:
            related.append(alert)
        elif asset and a_asset == asset:
            related.append(alert)

    # إزالة التكرار مع الحفاظ على الترتيب
    seen = set()
    out = []
    for alert in related:
        aid = s(alert.get("id") or alert.get("group_id") or alert.get("aggregation_key"))
        if aid and aid in seen:
            continue
        if aid:
            seen.add(aid)
        out.append(alert)
    return out


def _best_confidence(case_obj: Dict[str, Any]) -> int:
    vals = []
    for key in ("confidence_score", "confidence", "confidence_percent"):
        if case_obj.get(key) is not None:
            vals.append(n(case_obj.get(key)))
    for m in case_obj.get("rule_matches") or []:
        if isinstance(m, dict):
            vals.append(n(m.get("confidence")))
    vals = [x for x in vals if x > 0]
    return max(vals) if vals else 0


def _case_correlation_axes(case_obj: Dict[str, Any], host_groups: int, network_groups: int) -> List[Dict[str, Any]]:
    axes = case_obj.get("correlation_axes")
    if isinstance(axes, list) and axes:
        return axes
    asset = s(case_obj.get("asset"), "الأصل")
    return [
        {
            "axis": "asset_match",
            "ok": bool(asset),
            "label_ar": "نفس الأصل",
            "detail_ar": f"الأدلة منسوبة إلى {asset}.",
        },
        {
            "axis": "time_window_match",
            "ok": True,
            "label_ar": "نفس النافذة الزمنية",
            "detail_ar": "الأدلة ظهرت ضمن نافذة التحليل الحالية.",
        },
        {
            "axis": "host_network_overlap",
            "ok": host_groups > 0 and network_groups > 0,
            "label_ar": "تقاطع جهاز/شبكة",
            "detail_ar": "يوجد دليل من Wazuh وSuricata." if host_groups > 0 and network_groups > 0 else "لا يوجد تقاطع كامل بين Wazuh وSuricata.",
        },
    ]


def _first_nonempty(*values: Any) -> str:
    for value in values:
        text = s(value)
        if text and text != "-":
            return text
    return ""


def _case_known_ips(alerts: List[Dict[str, Any]]) -> List[str]:
    found = []
    for alert in alerts:
        for ip in list(alert.get("src_ips") or []) + list(alert.get("dest_ips") or []):
            info = _classify_ip(ip) if "_classify_ip" in globals() else {"type": ""}
            if info.get("type") in {"internal", "loopback"} and ip not in found:
                found.append(ip)
        for sample in alert.get("samples") or []:
            if not isinstance(sample, dict):
                continue
            for key in ("src_ip", "dest_ip"):
                ip = s(sample.get(key))
                if not ip:
                    continue
                info = _classify_ip(ip) if "_classify_ip" in globals() else {"type": ""}
                if info.get("type") in {"internal", "loopback"} and ip not in found:
                    found.append(ip)
    return found[:10]


def _case_external_ips(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for alert in alerts:
        raw_ips = []
        raw_ips.extend(list(alert.get("src_ips") or []))
        raw_ips.extend(list(alert.get("dest_ips") or []))
        for sample in alert.get("samples") or []:
            if isinstance(sample, dict):
                raw_ips.extend([sample.get("src_ip"), sample.get("dest_ip")])
        for ip in raw_ips:
            ip = s(ip)
            if not ip:
                continue
            info = _classify_ip(ip) if "_classify_ip" in globals() else {"type": ""}
            if info.get("type") == "external":
                counts[ip] = counts.get(ip, 0) + 1
    return [{"ip": ip, "count": count, "intel": _classify_ip(ip) if "_classify_ip" in globals() else {}} for ip, count in sorted(counts.items(), key=lambda x: x[1], reverse=True)[:15]]


def _case_timeline_from_groups(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for alert in alerts:
        rows.append({
            "time": alert.get("last_seen") or alert.get("first_seen") or alert.get("timestamp"),
            "first_seen": alert.get("first_seen"),
            "last_seen": alert.get("last_seen"),
            "source": alert.get("source"),
            "title_ar": alert.get("title_ar") or alert.get("rule") or "تنبيه",
            "rule": alert.get("original_rule") or alert.get("rule"),
            "record_class": alert.get("record_class"),
            "event_category": alert.get("event_category"),
            "severity": alert.get("severity"),
            "count": alert.get("count") or alert.get("event_count") or 1,
            "src_ips": alert.get("src_ips") or [],
            "dest_ips": alert.get("dest_ips") or [],
            "aggregation_key": alert.get("aggregation_key"),
            "group_id": alert.get("group_id") or alert.get("id"),
            "reason_ar": alert.get("aggregation_reason_ar"),
        })
    return sorted(rows, key=lambda x: s(x.get("time")), reverse=True)[:80]


def _case_wazuh_context(asset: str, host_alerts: List[Dict[str, Any]], all_alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    def matching(rule_words: List[str]) -> List[Dict[str, Any]]:
        out = []
        for alert in host_alerts:
            blob = (s(alert.get("rule")) + " " + s(alert.get("original_rule")) + " " + s(alert.get("title_ar"))).lower()
            if any(word in blob for word in rule_words):
                out.append(alert)
        return out

    known_ips = _case_known_ips(all_alerts)
    rootcheck = matching(["rootcheck", "rootkit", "anomaly"])
    sudo_login = matching(["sudo", "login session", "pam"])
    apparmor = matching(["apparmor", "denied"])
    promiscuous = matching(["promiscuous", "sniffing"])
    systemd = matching(["systemd", "service exited", "failure"])

    return {
        "agent": asset,
        "agent_name": asset,
        "host": asset,
        "hostname": asset,
        "agent_id": _first_nonempty(*(a.get("agent_id") for a in host_alerts if isinstance(a, dict))),
        "known_ips": known_ips,
        "last_seen": max([s(a.get("last_seen") or a.get("timestamp")) for a in host_alerts] or [""]),
        "events": sum(n(a.get("count") or a.get("event_count") or 1) for a in host_alerts),
        "event_count": sum(n(a.get("count") or a.get("event_count") or 1) for a in host_alerts),
        "groups": host_alerts,
        "groups_count": len(host_alerts),
        "items": host_alerts,
        "rootcheck": rootcheck,
        "rootcheck_count": sum(n(a.get("count") or 1) for a in rootcheck),
        "sudo_login": sudo_login,
        "sudo_login_count": sum(n(a.get("count") or 1) for a in sudo_login),
        "apparmor": apparmor,
        "apparmor_count": sum(n(a.get("count") or 1) for a in apparmor),
        "promiscuous": promiscuous,
        "promiscuous_count": sum(n(a.get("count") or 1) for a in promiscuous),
        "systemd_failures": systemd,
        "systemd_failures_count": sum(n(a.get("count") or 1) for a in systemd),
        "raw": host_alerts[:20],
    }


def _case_suricata_context(network_alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    protocol_counts: Dict[str, int] = {}
    rule_counts: Dict[str, int] = {}

    for alert in network_alerts:
        rule = s(alert.get("original_rule") or alert.get("rule") or alert.get("title_ar"), "Unknown")
        rule_counts[rule] = rule_counts.get(rule, 0) + n(alert.get("count") or 1)
        for sample in alert.get("samples") or []:
            if isinstance(sample, dict):
                proto = s(sample.get("protocol") or sample.get("proto") or sample.get("event_type"))
                if proto:
                    protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

    return {
        "events": sum(n(a.get("count") or a.get("event_count") or 1) for a in network_alerts),
        "event_count": sum(n(a.get("count") or a.get("event_count") or 1) for a in network_alerts),
        "groups": network_alerts,
        "groups_count": len(network_alerts),
        "items": network_alerts,
        "external_ips": _case_external_ips(network_alerts),
        "top_rules": [{"rule": k, "count": v} for k, v in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:10]],
        "protocols": [{"protocol": k, "count": v} for k, v in sorted(protocol_counts.items(), key=lambda x: x[1], reverse=True)[:10]],
        "raw": network_alerts[:20],
    }


def _src_has(alert: Dict[str, Any], name: str) -> bool:
    wanted = s(name).lower()
    src = s(alert.get("source")).lower()
    record_class = s(alert.get("record_class")).lower()

    # الاعتماد الأساسي على source حتى لا نحسب الأدلة الهجينة مرتين
    if src:
        return src == wanted

    # fallback فقط إذا source غير موجود
    if wanted == "wazuh":
        return record_class.startswith("host_") or record_class in {"host_alert", "host_event"}

    if wanted == "suricata":
        return record_class.startswith("network_") or record_class in {"security_alert", "network_telemetry"}

    return False


def _safe_list(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _evidence_time(alert: Dict[str, Any]) -> str:
    return s(
        alert.get("time")
        or alert.get("timestamp")
        or alert.get("last_seen")
        or alert.get("first_seen")
        or alert.get("@timestamp")
    )


def _normalize_timeline(alerts: List[Dict[str, Any]], limit: int = 80) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    for alert in alerts:
        base_time = _evidence_time(alert)
        samples = _safe_list(alert.get("samples"))

        if samples:
            for sample in samples[:3]:
                rows.append({
                    "time": _evidence_time(sample) or base_time,
                    "timestamp": _evidence_time(sample) or base_time,
                    "source": sample.get("source") or alert.get("source"),
                    "title_ar": sample.get("title_ar") or alert.get("title_ar") or alert.get("rule") or "دليل",
                    "rule": sample.get("rule") or alert.get("original_rule") or alert.get("rule"),
                    "record_class": sample.get("record_class") or alert.get("record_class"),
                    "event_category": sample.get("event_category") or alert.get("event_category"),
                    "severity": alert.get("severity"),
                    "count": alert.get("count") or alert.get("event_count") or 1,
                    "src_ip": sample.get("src_ip") or "",
                    "dest_ip": sample.get("dest_ip") or "",
                    "protocol": sample.get("protocol") or "",
                    "group_id": alert.get("group_id") or alert.get("id"),
                })
        else:
            rows.append({
                "time": base_time,
                "timestamp": base_time,
                "source": alert.get("source"),
                "title_ar": alert.get("title_ar") or alert.get("rule") or "دليل",
                "rule": alert.get("original_rule") or alert.get("rule"),
                "record_class": alert.get("record_class"),
                "event_category": alert.get("event_category"),
                "severity": alert.get("severity"),
                "count": alert.get("count") or alert.get("event_count") or 1,
                "src_ips": alert.get("src_ips") or [],
                "dest_ips": alert.get("dest_ips") or [],
                "group_id": alert.get("group_id") or alert.get("id"),
            })

    return sorted(rows, key=lambda x: s(x.get("time")), reverse=True)[:limit]


def _normalize_mitre(alerts: List[Dict[str, Any]], limit: int = 20) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()

    for alert in alerts:
        for m in alert.get("mitre") or []:
            if not isinstance(m, dict):
                continue

            mid = s(m.get("id") or m.get("technique") or m.get("technique_id"), "—")
            name = s(m.get("name") or m.get("technique_name"), "Unmapped")
            tactic = s(m.get("tactic") or m.get("tactics"), "—")

            key = f"{mid}|{name}"
            if key in seen:
                continue
            seen.add(key)

            why_ar = s(m.get("why_ar"))
            if not why_ar:
                rule = s(alert.get("original_rule") or alert.get("rule") or alert.get("title_ar"))
                why_ar = f"مرتبطة بالدليل: {rule}" if rule else "مرتبطة بالأدلة المجمعة في هذه القضية."

            out.append({
                "id": mid,
                "technique": mid,
                "name": name,
                "tactic": tactic,
                "why_ar": why_ar,
                "reason_ar": why_ar,
            })

    return out[:limit]


def _normalize_confidence_explanation(value: Any) -> List[str]:
    out: List[str] = []

    if not isinstance(value, list):
        return out

    for x in value:
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            txt = s(
                x.get("reason_ar")
                or x.get("detail_ar")
                or x.get("title_ar")
                or x.get("reason")
                or x.get("label_ar")
            )
            if txt:
                out.append(txt)
        else:
            txt = s(x)
            if txt:
                out.append(txt)

    return out



def _context_summary(alerts: List[Dict[str, Any]], source_name: str) -> Dict[str, Any]:
    src_alerts = [a for a in alerts if _src_has(a, source_name)]
    total_events = sum(n(a.get("count") or a.get("event_count") or 1) for a in src_alerts)

    rule_counts: Dict[str, int] = {}
    for a in src_alerts:
        rule = s(a.get("original_rule") or a.get("rule") or a.get("title_ar"), "Unknown")
        rule_counts[rule] = rule_counts.get(rule, 0) + n(a.get("count") or a.get("event_count") or 1)

    top_pairs = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    top_lines = [f"{rule} ({count})" for rule, count in top_pairs]
    top_objects = [{"rule": rule, "signature": rule, "count": count} for rule, count in top_pairs]

    def external_ip_list(rows: List[Dict[str, Any]]) -> List[str]:
        return sorted({
            ip
            for a in rows
            for ip in (a.get("src_ips") or []) + (a.get("dest_ips") or [])
            if ip and not ip.startswith("192.168.") and not ip.startswith("10.") and not ip.startswith("172.")
        })[:20]

    common = {
        # group-level count for UI cards, not raw event count
        "count": len(src_alerts),
        "groups_count": len(src_alerts),
        "event_count": total_events,
        "events": total_events,
        "groups": src_alerts[:30],
        "items": src_alerts[:30],
        "raw": src_alerts[:20],
    }

    if source_name.lower() == "wazuh":
        def rule_text(a: Dict[str, Any]) -> str:
            return s(a.get("rule") or a.get("original_rule") or a.get("title_ar")).lower()

        rootcheck = [a for a in src_alerts if "rootcheck" in rule_text(a)]
        sudo_login = [a for a in src_alerts if any(k in rule_text(a) for k in ["sudo", "login", "pam", "authentication"])]
        apparmor = [a for a in src_alerts if "apparmor" in rule_text(a)]
        promiscuous = [a for a in src_alerts if "promiscuous" in rule_text(a)]
        systemd = [a for a in src_alerts if "systemd" in rule_text(a) or "service" in rule_text(a)]

        first = src_alerts[0] if src_alerts else {}
        agent_raw = first.get("agent")
        if isinstance(agent_raw, dict):
            agent_name = s(agent_raw.get("name"))
            agent_id = s(agent_raw.get("id"))
        else:
            agent_name = s(agent_raw)
            agent_id = ""
        agent_name = agent_name or s(first.get("agent_name") or first.get("asset") or first.get("target"))
        agent_id = agent_id or s(first.get("agent_id"))

        known_ips = sorted({ip for a in src_alerts for ip in (a.get("src_ips") or []) + (a.get("dest_ips") or []) if ip})[:20]
        last_seen = max([s(a.get("last_seen") or a.get("first_seen") or a.get("timestamp")) for a in src_alerts] or [""])

        common.update({
            # Reports render these as strings; keep them textual.
            "top_rules": top_lines,
            # Case workbench can use this if it wants objects later.
            "top_rule_objects": top_objects,
            "agent": agent_name,
            "agent_name": agent_name,
            "agent_id": agent_id,
            "known_ips": known_ips,
            "last_seen": last_seen,
            "rootcheck_count": len(rootcheck),
            "sudo_login_count": len(sudo_login),
            "apparmor_count": len(apparmor),
            "promiscuous_count": len(promiscuous),
            "systemd_failures_count": len(systemd),
        })
        return common

    ext_ips = external_ip_list(src_alerts)
    common.update({
        # Reports render top_signatures as strings.
        "top_signatures": top_lines,
        # Case workbench expects top_rules as objects with rule/count.
        "top_rules": top_objects,
        "top_rule_objects": top_objects,
        "external_ips": [{"ip": ip, "value": ip} for ip in ext_ips],
    })
    return common


def _normalize_process_context(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []

    for alert in alerts:
        samples = _safe_list(alert.get("samples"))
        if samples:
            source_rows = samples[:5]
        else:
            source_rows = [alert]

        for item in source_rows:
            proc = s(
                item.get("process")
                or item.get("process_name")
                or item.get("process.name")
                or item.get("program")
                or item.get("exe")
            )

            parent = s(
                item.get("parent_process")
                or item.get("parent_process_name")
                or item.get("process.parent.name")
            )

            pid = s(item.get("pid") or item.get("process.pid"))
            ppid = s(item.get("ppid") or item.get("process.parent.pid"))

            rows.append({
                "time": _evidence_time(item) or _evidence_time(alert),
                "process": proc,
                "process_name": proc,
                "parent": parent,
                "parent_process": parent,
                "pid": pid,
                "ppid": ppid,
                "rule": item.get("rule") or alert.get("original_rule") or alert.get("rule"),
                "title_ar": item.get("title_ar") or alert.get("title_ar") or alert.get("rule"),
                "source": item.get("source") or alert.get("source"),
            })

    has_tree = any(r.get("process") or r.get("parent") or r.get("pid") or r.get("ppid") for r in rows)

    return {
        "has_tree": has_tree,
        "items": rows[:80],
        "events": rows[:80],
        "note_ar": "" if has_tree else "لا توجد حقول PID/Parent كافية لبناء شجرة عمليات كاملة؛ يتم عرض سياق السجلات المتاح فقط.",
    }


def _case_actions(case_id: str, asset: str) -> Dict[str, List[Dict[str, Any]]]:
    return {
        "safe": [
            {"id": "collect_evidence", "label_ar": "جمع أدلة", "case_id": case_id, "asset": asset, "level": "safe"},
            {"id": "check_agent", "label_ar": "فحص حالة الوكيل", "case_id": case_id, "asset": asset, "level": "safe"},
            {"id": "add_watchlist", "label_ar": "إضافة للمراقبة", "case_id": case_id, "asset": asset, "level": "safe"},
        ],
        "guarded": [
            {"id": "run_full_scan", "label_ar": "تشغيل فحص كامل", "case_id": case_id, "asset": asset, "level": "guarded", "requires_approval": True},
            {"id": "block_ip", "label_ar": "حظر IP", "case_id": case_id, "asset": asset, "level": "guarded", "requires_approval": True},
        ],
        "dangerous": [
            {"id": "isolate_endpoint", "label_ar": "عزل الجهاز", "case_id": case_id, "asset": asset, "level": "dangerous", "requires_confirmation": True},
        ],
    }


def case_detail_payload(case_id: str, period: str = "7d") -> Dict[str, Any]:
    data = call(st, "case_detail", case_id=case_id, period=period, default=None)
    if data is None:
        data = call(st, "case", case_id=case_id, period=period, default=None)
    if data is None:
        data = call(ce, "case_detail", case_id, default=None)

    case_obj: Dict[str, Any] = {}
    if isinstance(data, dict):
        case_obj = dict(data.get("effective_case") or data.get("case") or data)

    if not case_obj or not case_obj.get("id"):
        all_cases = items(cases_payload(period=period, limit=500))
        case_obj = next((x for x in all_cases if s(x.get("id")) == case_id), None) or {}

    if not case_obj:
        raise HTTPException(status_code=404, detail="case not found")

    asset = s(case_obj.get("asset") or case_obj.get("target"), "unknown")
    related = _case_related_alerts(case_obj, period=period, limit=5000)

    host_evidence = [a for a in related if _src_has(a, "wazuh")]
    network_evidence = [a for a in related if _src_has(a, "suricata")]

    host_groups = n(case_obj.get("host_groups")) or len(host_evidence)
    network_groups = n(case_obj.get("network_groups")) or len(network_evidence)
    evidence_count = n(case_obj.get("evidence_count")) or sum(n(a.get("count") or a.get("event_count") or 1) for a in related)
    confidence = _best_confidence(case_obj)

    case_obj["host_groups"] = host_groups
    case_obj["network_groups"] = network_groups
    case_obj["evidence_count"] = evidence_count
    case_obj["confidence_score"] = confidence
    case_obj["confidence"] = confidence
    case_obj["correlation_axes"] = _case_correlation_axes(case_obj, host_groups, network_groups)

    timeline = _normalize_timeline(related, limit=80)
    wazuh_context = _context_summary(related, "wazuh")
    suricata_context = _context_summary(related, "suricata")

    mitre = _normalize_mitre(related, limit=20)

    confidence_explanation = []
    for m in case_obj.get("rule_matches") or []:
        if isinstance(m, dict):
            confidence_explanation.append({
                "title_ar": m.get("title_ar"),
                "confidence": m.get("confidence"),
                "reason_ar": m.get("reason_ar"),
                "evidence_count": m.get("evidence_count"),
                "sources": m.get("sources"),
            })

    if not confidence_explanation:
        confidence_explanation = [
            {
                "title_ar": "تفسير الثقة",
                "confidence": confidence,
                "reason_ar": "تم حساب الثقة من وجود أدلة Wazuh وSuricata مرتبطة بنفس الأصل ومحاور ارتباط مكتملة.",
                "evidence_count": evidence_count,
                "sources": case_obj.get("effective_sources") or [],
            }
        ]

    response = response_payload(period=period, case_id=case_id)
    actions = _case_actions(case_id, asset)

    process_context = _normalize_process_context(related)

    out = {
        "type": "operations_case_detail",
        "case_id": case_id,
        "case": case_obj,
        "effective_case": case_obj,
        "risk_score": case_obj.get("risk_score"),
        "readiness_score": case_obj.get("readiness_score"),
        "confidence_score": confidence,
        "confidence": confidence,
        "host_groups": host_groups,
        "network_groups": network_groups,
        "evidence_count": evidence_count,
        "wazuh_count": wazuh_context["event_count"],
        "suricata_count": suricata_context["event_count"],
        "sources_count": {
            "wazuh": wazuh_context["event_count"],
            "suricata": suricata_context["event_count"],
        },
        "correlation_axes": case_obj["correlation_axes"],
        "story": {
            "summary_ar": (
                f"رصد النظام قضية على الأصل {asset} بدرجة خطر {n(case_obj.get('risk_score'))}. "
                f"تم رفعها كتحقيق هجين بسبب ترابط أدلة الجهاز والشبكة ضمن نفس الأصل أو نافذة زمنية قريبة. "
                f"التوصية الحالية: {s(case_obj.get('next_best_action_ar'))}"
            )
        },
        "host_evidence": host_evidence,
        "network_evidence": network_evidence,
        "timeline": timeline,
        "evidence_timeline": timeline,
        "wazuh_context": wazuh_context,
        "suricata_context": suricata_context,
        "process_context": process_context,
        "mitre": mitre,
        "mitre_mapping": mitre,
        "confidence_explanation": _normalize_confidence_explanation(confidence_explanation),
        "local_threat_intel": _case_external_ips(network_evidence),
        "impact_analysis": {
            "summary_ar": "تجاهل القضية قد يسمح باستمرار نشاط شبكة مرتبط بمؤشرات جهاز عالية الخطورة.",
            "ignore_risk_ar": "قد يستمر النشاط الشبكي أو تنخفض رؤية الوكيل بدون تحقيق.",
            "response_impact_ar": "إضافة الأصل للمراقبة آمنة، أما العزل فيحتاج اعتمادًا لأنه إجراء عالي التأثير.",
        },
        "response": response,
        "investigation_actions": actions,
        "actions": actions,
        "related_alerts": related,
        "grouped_alert_refs": [{"id": a.get("id") or a.get("group_id"), "title_ar": a.get("title_ar"), "count": a.get("count"), "source": a.get("source")} for a in related],
    }

    # توافق إضافي لمن يقرأ الحقول من داخل detail
    out["detail"] = {
        "host_evidence": host_evidence,
        "network_evidence": network_evidence,
        "timeline": timeline,
        "wazuh_context": wazuh_context,
        "suricata_context": suricata_context,
        "confidence_score": confidence,
        "correlation_axes": case_obj["correlation_axes"],
        "investigation_actions": actions,
    }

    return out


# Lightweight adapter for /operations/cases.
# The case detail/report endpoints remain full-fidelity; only the list endpoint is trimmed.
def _case_list_item(case_obj: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(case_obj, dict):
        return {}

    effective_sources = case_obj.get("effective_sources") or case_obj.get("sources") or []
    if not isinstance(effective_sources, list):
        effective_sources = [effective_sources]

    return {
        "id": case_obj.get("id") or case_obj.get("case_id"),
        "case_id": case_obj.get("id") or case_obj.get("case_id"),
        "title_ar": case_obj.get("title_ar") or case_obj.get("title") or "قضية أمنية",
        "title": case_obj.get("title") or case_obj.get("title_ar") or "Security case",
        "status": case_obj.get("status") or "in_review",
        "asset": case_obj.get("asset") or case_obj.get("target") or "unknown",
        "target": case_obj.get("target") or case_obj.get("asset") or "unknown",
        "risk_score": n(case_obj.get("risk_score")),
        "readiness_score": n(case_obj.get("readiness_score")),
        "confidence": n(case_obj.get("confidence") or case_obj.get("confidence_score")),
        "confidence_score": n(case_obj.get("confidence_score") or case_obj.get("confidence")),
        "host_groups": n(case_obj.get("host_groups")),
        "network_groups": n(case_obj.get("network_groups")),
        "evidence_count": n(case_obj.get("evidence_count")),
        "updated_at": case_obj.get("updated_at") or case_obj.get("last_seen") or case_obj.get("created_at") or now_iso(),
        "created_at": case_obj.get("created_at") or case_obj.get("opened_at") or case_obj.get("first_seen"),
        "is_hybrid": bool(case_obj.get("is_hybrid") or ("wazuh" in [s(x).lower() for x in effective_sources] and "suricata" in [s(x).lower() for x in effective_sources])),
        "effective_sources": effective_sources,
        "next_best_action_ar": case_obj.get("next_best_action_ar") or case_obj.get("recommendation_ar") or "راجع الأدلة وحدد الإجراء المناسب.",
        # Keep only small UI-safe metadata. Do not include group_ids/raw evidence in list payload.
        "correlation_axes": case_obj.get("correlation_axes") or [],
    }


def _normalize_cases_list_payload(data: Any, period: str = "7d", limit: int = 100, source: str = "unknown") -> Dict[str, Any]:
    if isinstance(data, dict):
        raw_items = items(data)
        generated_at = data.get("generated_at") or now_iso()
        cache_meta = data.get("cache") if isinstance(data.get("cache"), dict) else {}
    elif isinstance(data, list):
        raw_items = [x for x in data if isinstance(x, dict)]
        generated_at = now_iso()
        cache_meta = {}
    else:
        raw_items = []
        generated_at = now_iso()
        cache_meta = {}

    light_items = [_case_list_item(x) for x in raw_items[:limit]]
    light_items = [x for x in light_items if x.get("id")]

    return {
        "type": "operations_cases",
        "period": period,
        "generated_at": generated_at,
        "cache": {
            "status": cache_meta.get("status") or source,
            "target_ms": cache_meta.get("target_ms", 300),
            "note": "lightweight-list-payload",
        },
        "items": light_items,
        "total": len(light_items),
    }



def _cases_from_index(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    # Phase 12D:
    # Read the lightweight case list from operations_standard_index.json through stabilizer_engine.read_index.
    # This avoids a slow snapshot/cases build on the first UI request after restart.
    idx = call(st, "read_index", default=None)
    if not isinstance(idx, dict):
        return {}

    cases_obj = idx.get("cases") or []
    if isinstance(cases_obj, dict):
        raw_items = items(cases_obj)
    elif isinstance(cases_obj, list):
        raw_items = [x for x in cases_obj if isinstance(x, dict)]
    else:
        raw_items = []

    if not raw_items:
        return {}

    return _normalize_cases_list_payload(raw_items, period=period, limit=limit, source="index")


def _cases_from_snapshot(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    snap = call(st, "snapshot", period=period, limit=limit, default=None)
    if not isinstance(snap, dict):
        return {}

    cases_obj = snap.get("cases") or snap.get("cases_payload") or {}
    if isinstance(cases_obj, dict) and items(cases_obj):
        return _normalize_cases_list_payload(cases_obj, period=period, limit=limit, source="snapshot")
    if isinstance(cases_obj, list) and cases_obj:
        return _normalize_cases_list_payload(cases_obj, period=period, limit=limit, source="snapshot")
    return {}


def fast_cases_payload(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    key = f"{period}:{limit}"
    now = time()
    if _CASES_LIST_CACHE.get("key") == key and _CASES_LIST_CACHE.get("data") is not None and float(_CASES_LIST_CACHE.get("expires") or 0) > now:
        cached = dict(_CASES_LIST_CACHE["data"])
        cached["cache"] = dict(cached.get("cache") or {})
        cached["cache"]["status"] = "memory-hit-light"
        return cached

    # Phase 12D: prefer the already-built index, then snapshot, then full fallback.
    payload = _cases_from_index(period=period, limit=limit)
    if not payload:
        payload = _cases_from_snapshot(period=period, limit=limit)
    if not payload:
        payload = _normalize_cases_list_payload(cases_payload(period=period, limit=limit), period=period, limit=limit, source="cases-fallback")

    _CASES_LIST_CACHE.update({"key": key, "expires": now + _CASES_LIST_CACHE_TTL_SECONDS, "data": payload})
    return payload


def _cases_from_live_projection(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    data = call(st, "cases", period=period, limit=limit, default=None)
    if isinstance(data, dict) and items(data):
        return _normalize_cases_list_payload(data, period=period, limit=limit, source="live-projection")
    return {}


def _cases_from_linked_alerts(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    payload = alerts_payload(period=period, include_telemetry=False, limit=max(limit * 3, 120), compact=True, view="primary")
    if isinstance(payload, dict):
        payload = _sxdr17_enrich_alerts_payload(payload, period=period, include_lab=False)
    rows = items(payload)
    by_case: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        cid = str(row.get("case_id") or "").strip()
        if not cid:
            continue
        current = by_case.setdefault(cid, {
            "id": cid,
            "case_id": cid,
            "title_ar": row.get("case_title_ar") or row.get("title_ar") or "قضية أمنية",
            "status": "in_review",
            "asset": row.get("asset_display") or row.get("asset") or row.get("target") or "unknown",
            "target": row.get("asset_display") or row.get("asset") or row.get("target") or "unknown",
            "risk_score": 0,
            "readiness_score": 0,
            "confidence_score": 0,
            "host_groups": 0,
            "network_groups": 0,
            "evidence_count": 0,
            "updated_at": row.get("last_seen") or row.get("updated_at") or row.get("first_seen") or now_iso(),
            "effective_sources": [],
            "group_ids": [],
            "source": "linked-alerts-fallback",
        })
        source = str(row.get("source") or "").lower()
        if source and source not in current["effective_sources"]:
            current["effective_sources"].append(source)
        if source == "wazuh":
            current["host_groups"] += 1
        if source == "suricata":
            current["network_groups"] += 1
        gid = row.get("group_id") or row.get("id") or row.get("aggregation_key")
        if gid and gid not in current["group_ids"]:
            current["group_ids"].append(gid)
        try:
            current["risk_score"] = max(int(current.get("risk_score") or 0), int(row.get("risk_score") or row.get("severity") or 0))
            current["evidence_count"] += int(row.get("count") or row.get("event_count") or 1)
        except Exception:
            current["evidence_count"] += 1
        updated = str(row.get("last_seen") or row.get("updated_at") or row.get("first_seen") or "")
        if updated and updated > str(current.get("updated_at") or ""):
            current["updated_at"] = updated

    cases = []
    for case in by_case.values():
        case["is_hybrid"] = bool(case.get("host_groups") and case.get("network_groups"))
        cases.append(case)
    cases.sort(key=lambda c: (str(c.get("updated_at") or ""), int(c.get("risk_score") or 0)), reverse=True)
    if not cases:
        return {}
    return _normalize_cases_list_payload(cases, period=period, limit=limit, source="linked-alerts-fallback")


def response_payload(period: str = "7d", case_id: str = "") -> Dict[str, Any]:
    data = call(st, "response", period=period, case_id=case_id, default=None)
    if data is None:
        data = call(st, "response_queue", period=period, case_id=case_id, default=None)
    if data is None:
        data = call(st, "response_state", period=period, case_id=case_id, default=None)

    if isinstance(data, dict):
        data.setdefault("type", "operations_response")
        data.setdefault("items", items(data))
        data.setdefault("total", len(data.get("items") or []))
        return _sxdr_ops_contract(data, kind="response")

    decisions = []
    for c in items(cases_payload(period=period, limit=100)):
        if case_id and s(c.get("id")) != case_id:
            continue
        decisions.append({
            "id": "decision-" + s(c.get("id"), "unknown"),
            "case_id": c.get("id"),
            "asset": c.get("asset"),
            "action": "add_watchlist",
            "status": "pending_approval",
            "risk": c.get("risk_score", 0),
            "safety_level": "safe",
            "reason_ar": c.get("next_best_action_ar") or "Recommended by S-XDR correlation.",
            "rollback_supported": True,
            "updated_at": c.get("updated_at") or now_iso(),
            "origin": "auto",
        })

    return _sxdr_ops_contract({"type": "operations_response", "items": decisions, "response": decisions, "decisions": decisions, "total": len(decisions)}, kind="response")


def admin_final_payload(period: str = "7d") -> Dict[str, Any]:
    data = call(st, "admin_final", period=period, default=None)
    if isinstance(data, dict):
        return data

    snap = snapshot_payload(period=period)
    return {
        "type": "operations_admin_final",
        "generated_at": now_iso(),
        "soc_metrics": {
            "open_cases": len(items(snap.get("cases"))),
            "alert_groups": len(items(snap.get("alerts"))),
            "mttd": "insufficient-data",
            "mttr": "insufficient-data",
        },
        "system_health": {
            "backend": {"status": "running"},
            "redis": {"status": "unknown"},
            "wazuh_visibility": {"status": "unknown"},
            "suricata_visibility": {"status": "unknown"},
        },
        "users": [],
        "rules": [],
        "playbooks": [],
    }


@router.get("/operations/snapshot")
def operations_snapshot(period: str = Query("7d"), limit: int = Query(120, ge=1, le=1000)) -> Dict[str, Any]:
    safe_limit = _sxdr_clamp_limit(limit, _sxdr_perf_setting_int("alerts_page_size", 120) or 120, 300)
    cache_key = f"operations_snapshot:{period}:{safe_limit}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        payload = _sxdr_apply_entity_contract(snapshot_payload(period=period, limit=safe_limit))
        if isinstance(payload, dict):
            _sxdr_last_good_set(cache_key, payload)
        return _sxdr_perf_cache_set(cache_key, payload, ttl=90)
    except Exception:
        last_good = _sxdr_last_good_get(cache_key)
        if isinstance(last_good, dict):
            return last_good
        raise


@router.post("/operations/rebuild-index")
def operations_rebuild_index(period: str = Query("7d"), _user=Depends(require_permission("manage_settings", "view_system"))) -> Dict[str, Any]:
    data = call(st, "rebuild_index", period=period, force=True, reason="manual_api", default=None)
    if isinstance(data, dict):
        return {
            "ok": True,
            "snapshot_cache": {
                "status": "miss-rebuilt",
                "age_ms": 0,
                "built_in_ms": data.get("built_in_ms"),
                "target_ms": 300,
            },
            "generated_at": data.get("generated_at") or now_iso(),
        }
    return {"ok": True, "snapshot_cache": {"status": "fallback", "target_ms": 300}, "generated_at": now_iso()}


def _runtime_case_link_map_phase13d() -> Dict[str, Dict[str, Any]]:
    # Explicit group_id/id/aggregation_key links only. No asset-only linking.
    try:
        import json as _json
        from pathlib import Path as _Path

        payload = {}
        for fp in [
            _Path("/app/data/operations_cases_list_index.json"),
            _Path("data/operations_cases_list_index.json"),
            _Path("core-system/data/operations_cases_list_index.json"),
        ]:
            if fp.exists():
                payload = _json.loads(fp.read_text(encoding="utf-8"))
                break

        rows = payload.get("items") or payload.get("cases") or []
        if not isinstance(rows, list):
            return {}

        out: Dict[str, Dict[str, Any]] = {}
        for c in rows:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("case_id") or c.get("id") or "")
            if not cid:
                continue
            title = c.get("title_ar") or c.get("title")
            gids = c.get("group_ids") or c.get("alert_group_ids") or []
            if not isinstance(gids, list):
                gids = []
            for gid in gids:
                key = str(gid or "")
                if key:
                    out[key] = {
                        "case_id": cid,
                        "case_title_ar": title,
                        "case_asset": c.get("asset"),
                    }
        return out
    except Exception as e:
        try:
            logger.warning("phase13d case link map failed: %s", e)
        except Exception:
            pass
        return {}


def _runtime_enrich_alerts_with_cases_phase13d(payload: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return payload

    links = _runtime_case_link_map_phase13d()
    if not links:
        return payload

    def enrich_row(row: Any) -> Any:
        if not isinstance(row, dict):
            return row
        link = (
            links.get(str(row.get("group_id") or ""))
            or links.get(str(row.get("id") or ""))
            or links.get(str(row.get("aggregation_key") or ""))
        )
        if link:
            row = dict(row)
            row["case_id"] = row.get("case_id") or link.get("case_id")
            row["case_title_ar"] = row.get("case_title_ar") or link.get("case_title_ar")
            row["has_case"] = True
        else:
            row["has_case"] = bool(row.get("case_id") or row.get("has_case"))
        return row

    for key in ("items", "groups"):
        if isinstance(payload.get(key), list):
            payload[key] = [enrich_row(x) for x in payload.get(key)]

    payload["case_linking"] = {
        "mode": "explicit_group_id",
        "linked_groups": len(links),
        "source": "operations_cases_list_index",
    }
    return payload


def _runtime_case_light_by_id_phase13d(case_id: str) -> Dict[str, Any]:
    target = str(case_id or "")
    if not target:
        return {}
    try:
        import json as _json
        from pathlib import Path as _Path
        for fp in [
            _Path("/app/data/operations_cases_list_index.json"),
            _Path("data/operations_cases_list_index.json"),
            _Path("core-system/data/operations_cases_list_index.json"),
        ]:
            if not fp.exists():
                continue
            payload = _json.loads(fp.read_text(encoding="utf-8"))
            rows = payload.get("items") or payload.get("cases") or []
            if not isinstance(rows, list):
                continue
            for c in rows:
                if not isinstance(c, dict):
                    continue
                if str(c.get("id") or "") == target or str(c.get("case_id") or "") == target:
                    return c
    except Exception as e:
        try:
            logger.warning("phase13d read case light by id failed: %s", e)
        except Exception:
            pass
    return {}


def _runtime_attach_compact_alert_groups_phase13d(data: Dict[str, Any], case_id: str, period: str = "7d") -> Dict[str, Any]:
    if not isinstance(data, dict):
        data = {}

    light = _runtime_case_light_by_id_phase13d(case_id)
    if not light:
        return data

    case = data.get("case") if isinstance(data.get("case"), dict) else data
    if not isinstance(case, dict):
        case = {}

    for k, v in light.items():
        if case.get(k) in (None, "", [], {}):
            case[k] = v

    case["id"] = case.get("id") or light.get("id") or case_id
    case["case_id"] = case.get("case_id") or light.get("case_id") or case["id"]

    gids = case.get("group_ids") or light.get("group_ids") or []
    if not isinstance(gids, list):
        gids = []
    gidset = {str(x) for x in gids if str(x or "")}

    current_groups = case.get("groups") if isinstance(case.get("groups"), list) else []
    if not current_groups and gidset:
        try:
            compact = alerts_payload(period=period, include_telemetry=False, limit=5000, compact=True)
            rows = compact.get("items") or compact.get("groups") or []
            if isinstance(rows, list):
                current_groups = [
                    x for x in rows
                    if isinstance(x, dict)
                    and str(x.get("id") or x.get("group_id") or x.get("aggregation_key") or "") in gidset
                ]
        except Exception as e:
            try:
                logger.warning("phase13d attach compact alert groups failed: %s", e)
            except Exception:
                pass
            current_groups = []

    host_groups = [g for g in current_groups if str(g.get("source") or "").lower() == "wazuh"]
    network_groups = [g for g in current_groups if str(g.get("source") or "").lower() == "suricata"]

    case["groups"] = current_groups
    case["host_groups"] = host_groups
    case["network_groups"] = network_groups
    case["group_ids"] = list(gidset)
    case["effective_sources"] = case.get("effective_sources") or sorted({str(g.get("source") or "") for g in current_groups if g.get("source")})
    if case.get("evidence_count") in (None, "", 0):
        case["evidence_count"] = sum(int(g.get("count") or g.get("event_count") or 1) for g in current_groups)
    if case.get("confidence_score") in (None, ""):
        case["confidence_score"] = case.get("readiness_score") or 0
    if case.get("risk_score") in (None, ""):
        case["risk_score"] = 0

    out = dict(data)
    out["case"] = case
    for k, v in case.items():
        out.setdefault(k, v)
    out["phase13d_case_alert_linked"] = True
    return out



def _sxdr16b_is_lab_alert(row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    text = " ".join(
        str(row.get(k) or "")
        for k in [
            "title_ar", "title", "rule", "original_rule", "classification",
            "event_category", "signature", "alert_signature"
        ]
    ).lower()
    return (
        "lab_context" in text
        or "s-xdr test" in text
        or "sxdr test" in text
        or "سياق اختبار" in text
    )


def _sxdr16b_filter_lab_payload(payload: Dict[str, Any], include_lab: bool = False) -> Dict[str, Any]:
    if include_lab or not isinstance(payload, dict):
        if isinstance(payload, dict):
            payload["lab_filter"] = {"enabled": False, "mode": "include_lab"}
        return payload

    out = dict(payload)
    excluded = 0
    visible_rows = []

    for key in ("items", "groups"):
        rows = out.get(key)
        if isinstance(rows, list):
            kept = []
            for row in rows:
                if _sxdr16b_is_lab_alert(row):
                    excluded += 1
                    continue
                kept.append(row)
            out[key] = kept
            if key == "items":
                visible_rows = kept
            elif not visible_rows:
                visible_rows = kept

    if isinstance(visible_rows, list):
        visible_events = 0
        for row in visible_rows:
            if isinstance(row, dict):
                try:
                    visible_events += int(row.get("count") or row.get("event_count") or 1)
                except Exception:
                    visible_events += 1

        summary = dict(out.get("summary") or {})
        summary.update({
            "groups": len(visible_rows),
            "events": visible_events,
            "visible_groups": len(visible_rows),
            "visible_events": visible_events,
            "security_groups": len(visible_rows),
            "lab_groups_excluded": excluded,
            "high": sum(1 for x in visible_rows if isinstance(x, dict) and int(x.get("risk_score") or 0) >= 75),
            "linked": sum(1 for x in visible_rows if isinstance(x, dict) and bool(x.get("case_id"))),
            "wazuh": sum(1 for x in visible_rows if isinstance(x, dict) and str(x.get("source") or "").lower() == "wazuh"),
            "suricata": sum(1 for x in visible_rows if isinstance(x, dict) and str(x.get("source") or "").lower() == "suricata"),
        })
        out["summary"] = summary
        out["total"] = len(visible_rows)

    out["lab_filter"] = {
        "enabled": True,
        "mode": "exclude_lab_context_by_default",
        "excluded_groups": excluded,
        "reason": "clean_operational_mode",
        "include_lab_query": "include_lab=true",
    }
    return out



def _sxdr17_registry_paths() -> List[Any]:
    from pathlib import Path as _Path
    return [
        _Path("/app/data/operations_case_registry.json"),
        _Path("data/operations_case_registry.json"),
        _Path("core-system/data/operations_case_registry.json"),
    ]


def _sxdr17_standard_index_path():
    from pathlib import Path as _Path
    for fp in [
        _Path("/app/data/operations_standard_index.json"),
        _Path("data/operations_standard_index.json"),
        _Path("core-system/data/operations_standard_index.json"),
    ]:
        try:
            if fp.exists():
                return fp
        except Exception:
            pass
    return None


def _sxdr17_source_mtime() -> str:
    try:
        fp = _sxdr17_standard_index_path()
        if fp:
            from datetime import datetime as _dt, timezone as _tz
            return _dt.fromtimestamp(fp.stat().st_mtime, _tz.utc).isoformat()
    except Exception:
        pass
    return ""


def _sxdr17_items(v: Any) -> List[Dict[str, Any]]:
    if isinstance(v, list):
        return [x for x in v if isinstance(x, dict)]
    if isinstance(v, dict):
        if isinstance(v.get("items"), list):
            return [x for x in v.get("items") if isinstance(x, dict)]
        if isinstance(v.get("cases"), list):
            return [x for x in v.get("cases") if isinstance(x, dict)]
        return [x for x in v.values() if isinstance(x, dict)]
    return []


def _sxdr17_case_rows_from_engine(period: str = "7d", limit: int = 1000) -> List[Dict[str, Any]]:
    # Source of truth for cases: existing case decision engine/list payload.
    # This avoids treating the light file as truth.
    try:
        if callable(globals().get("fast_cases_payload")):
            payload = fast_cases_payload(period=period, limit=limit)
            rows = _sxdr17_items(payload.get("items") or payload.get("cases") or payload)
            if rows:
                return rows
    except Exception as e:
        try:
            logger.warning("phase17 fast_cases_payload read failed: %s", e)
        except Exception:
            pass

    # Fallback: read the standard index directly only when the engine helper cannot return rows.
    try:
        import json as _json
        fp = _sxdr17_standard_index_path()
        if fp and fp.exists():
            data = _json.loads(fp.read_text(encoding="utf-8"))
            rows = _sxdr17_items(data.get("cases"))
            if rows:
                return rows
            if isinstance(data.get("snapshot"), dict):
                rows = _sxdr17_items(data.get("snapshot", {}).get("cases"))
                if rows:
                    return rows
    except Exception as e:
        try:
            logger.warning("phase17 standard index case read failed: %s", e)
        except Exception:
            pass

    # Last fallback: old light list, if available.
    try:
        if callable(globals().get("_read_cases_light_index_payload")):
            payload = _read_cases_light_index_payload()
            rows = _sxdr17_items(payload.get("items") or payload.get("cases") or payload)
            if rows:
                return rows
    except Exception:
        pass

    return []


def _sxdr17_build_case_registry(period: str = "7d", limit: int = 1000) -> Dict[str, Any]:
    from datetime import datetime as _dt, timezone as _tz
    cases = []
    links: Dict[str, Dict[str, Any]] = {}

    for c in _sxdr17_case_rows_from_engine(period=period, limit=limit):
        if not isinstance(c, dict):
            continue
        cid = str(c.get("case_id") or c.get("id") or "")
        if not cid:
            continue

        gids = c.get("group_ids") if isinstance(c.get("group_ids"), list) else []
        if not gids:
            for key in ("groups", "host_groups", "network_groups"):
                arr = c.get(key)
                if isinstance(arr, list):
                    for g in arr:
                        if isinstance(g, dict):
                            gid = g.get("id") or g.get("group_id") or g.get("aggregation_key")
                            if gid:
                                gids.append(str(gid))

        slim = {
            "id": c.get("id") or cid,
            "case_id": cid,
            "title_ar": c.get("title_ar") or c.get("title") or "قضية أمنية",
            "asset": c.get("asset"),
            "status": c.get("status"),
            "case_type": c.get("case_type"),
            "risk_score": c.get("risk_score"),
            "risk_level": c.get("risk_level"),
            "confidence_score": c.get("confidence_score") if c.get("confidence_score") is not None else c.get("readiness_score"),
            "updated_at": c.get("updated_at") or c.get("last_seen"),
            "is_hybrid": bool(c.get("is_hybrid")),
            "effective_sources": c.get("effective_sources") if isinstance(c.get("effective_sources"), list) else [],
            "group_ids": [str(x) for x in gids if str(x or "")],
        }
        cases.append(slim)

        for gid in slim["group_ids"]:
            links[str(gid)] = {
                "case_id": cid,
                "case_title_ar": slim.get("title_ar"),
                "case_asset": slim.get("asset"),
                "case_risk_score": slim.get("risk_score"),
            }

    return {
        "type": "operations_case_registry",
        "period": period,
        "generated_at": _dt.now(_tz.utc).isoformat(),
        "source": "case_decision_engine",
        "source_mtime": _sxdr17_source_mtime(),
        "cases": cases,
        "links": links,
        "summary": {
            "cases": len(cases),
            "linked_group_ids": len(links),
        },
    }


def _sxdr17_write_registry(payload: Dict[str, Any]) -> None:
    try:
        import json as _json
        for fp in _sxdr17_registry_paths():
            try:
                fp.parent.mkdir(parents=True, exist_ok=True)
                tmp = fp.with_suffix(".json.tmp")
                tmp.write_text(_json.dumps(payload, ensure_ascii=False), encoding="utf-8")
                tmp.replace(fp)
                return
            except Exception:
                continue
    except Exception as e:
        try:
            logger.warning("phase17 registry write failed: %s", e)
        except Exception:
            pass


def _sxdr17_read_registry_file() -> Dict[str, Any]:
    try:
        import json as _json
        for fp in _sxdr17_registry_paths():
            try:
                if fp.exists():
                    payload = _json.loads(fp.read_text(encoding="utf-8"))
                    if isinstance(payload, dict):
                        return payload
            except Exception:
                continue
    except Exception:
        pass
    return {}


def _sxdr17_case_registry(period: str = "7d", force: bool = False) -> Dict[str, Any]:
    current_mtime = _sxdr17_source_mtime()
    cached = _sxdr17_read_registry_file()

    if (
        not force
        and isinstance(cached, dict)
        and isinstance(cached.get("cases"), list)
        and isinstance(cached.get("links"), dict)
        and len(cached.get("cases") or []) > 0
        and len(cached.get("links") or {}) > 0
        and (not current_mtime or cached.get("source_mtime") == current_mtime)
    ):
        cached["cache"] = {"status": "case-registry-hit", "source_mtime": cached.get("source_mtime")}
        return cached

    rebuilt = _sxdr17_build_case_registry(period=period)
    _sxdr17_write_registry(rebuilt)
    rebuilt["cache"] = {"status": "case-registry-rebuilt", "source_mtime": rebuilt.get("source_mtime")}
    return rebuilt



def _sxdr_balanced_alert_rows(rows: Any, limit: int = 60) -> List[Dict[str, Any]]:
    """
    Source-aware alert selection for /operations/alerts.

    The UI limit should apply to final alert groups, not to the early raw/event scan.
    This prevents one noisy source, usually Wazuh, from hiding important Suricata
    network security groups.
    """
    if not isinstance(rows, list):
        return []

    clean = [x for x in rows if isinstance(x, dict)]
    if not clean:
        return []

    final_limit = max(1, int(limit or 60))

    def iv(v: Any, default: int = 0) -> int:
        try:
            return int(float(v or default))
        except Exception:
            return default

    def sv(v: Any) -> str:
        return str(v or "").strip()

    def ts(row: Dict[str, Any]) -> str:
        return sv(row.get("last_seen") or row.get("updated_at") or row.get("first_seen") or row.get("time") or row.get("timestamp"))

    def src(row: Dict[str, Any]) -> str:
        s0 = sv(row.get("source") or row.get("detection_source") or row.get("collector_source")).lower()
        if s0:
            return s0
        sources = row.get("sources")
        if isinstance(sources, list):
            joined = " ".join(str(x).lower() for x in sources)
            if "suricata" in joined:
                return "suricata"
            if "wazuh" in joined:
                return "wazuh"
        return "unknown"

    def is_hybrid(row: Dict[str, Any]) -> bool:
        if row.get("is_hybrid"):
            return True
        sources = row.get("sources")
        if isinstance(sources, list):
            low = {str(x).lower() for x in sources}
            return "wazuh" in low and "suricata" in low
        return False

    def row_id(row: Dict[str, Any], idx: int = 0) -> str:
        return sv(row.get("group_id") or row.get("id") or row.get("aggregation_key") or f"row-{idx}")

    def rank(row: Dict[str, Any]):
        risk = iv(row.get("risk_score") or row.get("risk") or row.get("signal_score"))
        sev = iv(row.get("severity"))
        signal = iv(row.get("signal_score"))
        count = iv(row.get("count") or row.get("event_count"), 1)
        linked = 1 if row.get("case_id") or row.get("has_case") else 0
        hybrid = 1 if is_hybrid(row) else 0
        security = 1 if sv(row.get("record_class")) == "security_alert" else 0
        return (ts(row), hybrid, linked, risk, sev, signal, security, count)

    sorted_rows = sorted(clean, key=rank, reverse=True)

    buckets: Dict[str, List[Dict[str, Any]]] = {
        "hybrid": [],
        "suricata": [],
        "wazuh": [],
        "other": [],
    }

    for row in sorted_rows:
        if is_hybrid(row):
            buckets["hybrid"].append(row)
        else:
            s0 = src(row)
            if s0 == "suricata":
                buckets["suricata"].append(row)
            elif s0 == "wazuh":
                buckets["wazuh"].append(row)
            else:
                buckets["other"].append(row)

    selected: List[Dict[str, Any]] = []
    seen = set()

    def add_many(items: List[Dict[str, Any]], quota: int):
        nonlocal selected
        if quota <= 0:
            return
        for row in items:
            if len(selected) >= final_limit:
                return
            rid = row_id(row, len(selected))
            if rid in seen:
                continue
            selected.append(row)
            seen.add(rid)
            quota -= 1
            if quota <= 0:
                return

    # Flexible minimum visibility. If a source has no rows, nothing is reserved.
    # If it has only one important row, that one appears.
    hybrid_q = min(len(buckets["hybrid"]), max(3, final_limit // 10))
    suricata_q = min(len(buckets["suricata"]), max(5, final_limit // 6))
    wazuh_q = min(len(buckets["wazuh"]), max(10, final_limit // 3))

    add_many(buckets["hybrid"], hybrid_q)
    add_many(buckets["suricata"], suricata_q)
    add_many(buckets["wazuh"], wazuh_q)

    # Fill the rest globally by rank.
    add_many(sorted_rows, final_limit - len(selected))

    return sorted(selected, key=rank, reverse=True)[:final_limit]


def _sxdr_balanced_alerts_payload(payload: Dict[str, Any], limit: int = 60, offset: int = 0) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return payload

    out = dict(payload)
    rows = out.get("items") if isinstance(out.get("items"), list) else out.get("groups")
    total_available = int(out.get("total") or (len(rows) if isinstance(rows, list) else 0) or 0)
    offset = max(0, int(offset or 0))
    requested_limit = max(1, int(limit or 60))
    ranked = [_sxdr_stabilize_alert_row(x) for x in _sxdr_balanced_alert_rows(rows, limit=offset + requested_limit)]
    balanced = ranked[offset:offset + requested_limit]

    if isinstance(out.get("items"), list):
        out["items"] = balanced
    if isinstance(out.get("groups"), list):
        out["groups"] = balanced

    visible_events = 0
    for row in balanced:
        try:
            visible_events += int(row.get("count") or row.get("event_count") or 1)
        except Exception:
            visible_events += 1

    summary = dict(out.get("summary") or {})
    summary.update({
        "groups": len(balanced),
        "events": visible_events,
        "visible_groups": len(balanced),
        "visible_events": visible_events,
        "security_groups": len(balanced),
        "high": sum(1 for x in balanced if int(x.get("risk_score") or 0) >= 75 or int(x.get("severity") or 0) >= 7),
        "linked": sum(1 for x in balanced if bool(x.get("case_id") or x.get("has_case"))),
        "wazuh": sum(1 for x in balanced if str(x.get("source") or "").lower() == "wazuh"),
        "suricata": sum(1 for x in balanced if str(x.get("source") or "").lower() == "suricata"),
        "balanced_selection": True,
        "requested_limit": requested_limit,
        "offset": offset,
        "total_available": total_available,
        "has_more": offset + len(balanced) < total_available,
        "next_offset": offset + len(balanced) if offset + len(balanced) < total_available else None,
    })
    out["summary"] = summary
    out["total"] = total_available
    out["count"] = len(balanced)
    out["offset"] = offset
    out["limit"] = requested_limit
    out["has_more"] = offset + len(balanced) < total_available
    out["next_offset"] = offset + len(balanced) if offset + len(balanced) < total_available else None
    return out


def _sxdr_alert_pagination_meta(payload: Dict[str, Any], limit: int, offset: int) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    rows = out.get("items") if isinstance(out.get("items"), list) else []
    count = len(rows)
    try:
        total = int(out.get("total") or out.get("summary", {}).get("total_available") or count)
    except Exception:
        total = count
    limit = max(1, int(limit or count or 1))
    offset = max(0, int(offset or 0))
    has_more = total > offset + count
    next_offset = offset + count if has_more else None
    out.update({
        "total": total,
        "count": count,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": next_offset,
    })
    summary = dict(out.get("summary") or {})
    summary.update({"total_available": total, "count": count, "limit": limit, "offset": offset, "has_more": has_more, "next_offset": next_offset})
    out["summary"] = summary
    return out

def _sxdr17_enrich_alerts_payload(payload: Dict[str, Any], period: str = "7d", include_lab: bool = False) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return payload

    registry = _sxdr17_case_registry(period=period)
    links = registry.get("links") if isinstance(registry.get("links"), dict) else {}
    out = dict(payload)
    linked_count = 0

    def enrich(row: Any) -> Any:
        nonlocal linked_count
        if not isinstance(row, dict):
            return row
        key_candidates = [
            str(row.get("group_id") or ""),
            str(row.get("id") or ""),
            str(row.get("aggregation_key") or ""),
        ]
        link = None
        for k in key_candidates:
            if k and k in links:
                link = links[k]
                break
        if link:
            row = dict(row)
            row["case_id"] = row.get("case_id") or link.get("case_id")
            row["case_title_ar"] = row.get("case_title_ar") or link.get("case_title_ar")
            row["has_case"] = True
            linked_count += 1
        else:
            row = dict(row)
            row["has_case"] = bool(row.get("case_id") or row.get("has_case"))
        return row

    for key in ("items", "groups"):
        if isinstance(out.get(key), list):
            out[key] = [enrich(x) for x in out.get(key)]

    out["case_linking"] = {
        "mode": "case_registry_source_of_truth",
        "registry_cases": len(registry.get("cases") or []),
        "registry_links": len(links),
        "linked_rows": linked_count,
        "cache": registry.get("cache"),
    }

    if callable(globals().get("_sxdr16b_filter_lab_payload")):
        out = _sxdr16b_filter_lab_payload(out, include_lab=include_lab)
        # preserve case_linking after lab filter
        out["case_linking"] = out.get("case_linking") or {
            "mode": "case_registry_source_of_truth",
            "registry_cases": len(registry.get("cases") or []),
            "registry_links": len(links),
            "linked_rows": linked_count,
            "cache": registry.get("cache"),
        }

    return out


@router.get("/operations/case-registry")
def operations_case_registry(period: str = Query("7d"), force: bool = Query(False)) -> Dict[str, Any]:
    return _sxdr17_case_registry(period=period, force=force)


@router.get("/operations/alerts")
def operations_alerts(
    period: str = Query("7d"),
    include_telemetry: bool = False,
    view: str = Query("primary", pattern="^(primary|context|all)$"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    compact: bool = Query(True),
    include_lab: bool = Query(False),
) -> Dict[str, Any]:
    # Read a modest internal sample, then apply the requested limit to final groups.
    # Larger drill-downs remain available through /operations/alerts/{group_id}/events.
    max_scan = _sxdr_perf_setting_int("alerts_max_scan_limit", 1000) or 1000
    default_limit = _sxdr_perf_setting_int("alerts_default_limit", int(limit or 100)) or int(limit or 100)
    requested_limit = _sxdr_clamp_limit(limit, default_limit, 200)
    offset = max(0, int(offset or 0))
    cache_key = f"operations_alerts:{period}:{include_telemetry}:{view}:{requested_limit}:{offset}:{compact}:{include_lab}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached
    scan_limit = min(max(requested_limit + int(offset or 0), 120), max(120, max_scan))
    effective_view = view if view in {"primary", "context", "all"} else "primary"
    if include_telemetry and effective_view == "primary":
        effective_view = "all"
    try:
        payload = _sxdr_fast_alerts_payload_from_index(period=period, include_telemetry=include_telemetry, limit=scan_limit, compact=compact, view=effective_view)
        if payload is None:
            payload = _sxdr_last_good_get(cache_key) or {
                "type": "operations_alerts",
                "period": period,
                "view": effective_view,
                "cache": {"status": "fast-read-miss-no-index", "stale_ok": True, "rebuild_skipped": True},
                "items": [],
                "groups": [],
                "total": 0,
                "summary": {"total": 0, "events": 0, "view": effective_view, "include_telemetry": bool(include_telemetry or effective_view == "all")},
            }
        payload = _sxdr17_enrich_alerts_payload(payload, period=period, include_lab=include_lab)
        payload = _sxdr_balanced_alerts_payload(payload, limit=requested_limit, offset=offset)
    except Exception:
        last_good = _sxdr_last_good_get(cache_key)
        if isinstance(last_good, dict):
            return last_good
        raise
    result = _sxdr_ops_contract(payload, kind="alerts")
    if isinstance(result, dict):
        result = _sxdr_alert_pagination_meta(result, limit=requested_limit, offset=offset)
        _sxdr_last_good_set(cache_key, result)
    return _sxdr_perf_cache_set(cache_key, result, ttl=120)

@router.get("/operations/alerts/{group_id}/events")
def operations_alert_group_events(
    group_id: str,
    period: str = Query("7d"),
    limit: int = Query(200, ge=1, le=2000),
) -> Dict[str, Any]:
    data = call(st, "alert_group_events", group_id=group_id, period=period, limit=limit, default=None)
    if isinstance(data, dict):
        return data

    group = next((x for x in items(alerts_payload(period=period, limit=800)) if s(x.get("id") or x.get("group_id")) == group_id), None)
    if not group:
        raise HTTPException(status_code=404, detail="alert group not found")

    events = group.get("events") or group.get("samples") or []
    return {"type": "alert_group_events", "group_id": group_id, "items": events[:limit], "total": len(events)}


def _cases_from_index_file_direct(period: str = "7d", limit: int = 100) -> Dict[str, Any]:
    # Read tiny materialized cases file first. Do not parse operations_standard_index.json here.
    try:
        import json as _json
        from pathlib import Path as _Path
        from datetime import datetime as _datetime, timezone as _timezone

        for fp in [
            _Path("/app/data/operations_cases_list_index.json"),
            _Path("data/operations_cases_list_index.json"),
            _Path("core-system/data/operations_cases_list_index.json"),
        ]:
            if not fp.exists():
                continue

            payload = _json.loads(fp.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                continue

            rows = payload.get("items") or []
            if not isinstance(rows, list):
                rows = []

            rows = [x for x in rows if isinstance(x, dict)][:limit]
            payload["items"] = rows
            payload["total"] = payload.get("total", len(rows))
            payload["period"] = payload.get("period") or period
            payload["type"] = payload.get("type") or "operations_cases"

            cache = dict(payload.get("cache") or {})
            cache["status"] = "cases-light-file"
            cache["path"] = str(fp)
            cache["mtime"] = _datetime.fromtimestamp(fp.stat().st_mtime, _timezone.utc).isoformat()
            payload["cache"] = cache
            return payload

    except Exception as e:
        try:
            logger.warning("cases light file read failed: %s", e)
        except Exception:
            pass

    return {}




def _sxdr16_now_iso() -> str:
    from datetime import datetime as _dt, timezone as _tz
    return _dt.now(_tz.utc).isoformat()


def _sxdr16_light_cases() -> List[Dict[str, Any]]:
    try:
        if callable(globals().get("_case_light_items")):
            rows = _case_light_items()
            if isinstance(rows, list):
                return [x for x in rows if isinstance(x, dict)]
        if callable(globals().get("_read_cases_light_index_payload")):
            payload = _read_cases_light_index_payload()
        else:
            import json as _json
            from pathlib import Path as _Path
            payload = {}
            for fp in [
                _Path("/app/data/operations_cases_list_index.json"),
                _Path("data/operations_cases_list_index.json"),
                _Path("core-system/data/operations_cases_list_index.json"),
            ]:
                if fp.exists():
                    payload = _json.loads(fp.read_text(encoding="utf-8"))
                    break
        rows = payload.get("items") or payload.get("cases") or []
        return [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    except Exception as e:
        try:
            logger.warning("phase16a light cases read failed: %s", e)
        except Exception:
            pass
        return []


def _sxdr16_alerts(period: str = "7d", limit: int = 5000) -> List[Dict[str, Any]]:
    try:
        payload = alerts_payload(period=period, include_telemetry=False, limit=limit, compact=True)
        payload = _sxdr17_enrich_alerts_payload(payload, period=period, include_lab=False)
        rows = payload.get("items") or payload.get("groups") or []
        return [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    except Exception as e:
        try:
            logger.warning("phase16a alerts read failed: %s", e)
        except Exception:
            pass
        return []


def _sxdr16_text(row: Dict[str, Any]) -> str:
    vals = []
    for k in [
        "id", "group_id", "aggregation_key", "title_ar", "title", "rule",
        "original_rule", "asset", "source", "classification", "case_id",
        "case_title_ar", "risk_level", "event_category"
    ]:
        v = row.get(k)
        if v is not None:
            vals.append(str(v))
    return " ".join(vals).lower()


def _sxdr16_alert_time(row: Dict[str, Any]) -> str:
    return str(row.get("last_seen") or row.get("updated_at") or row.get("first_seen") or row.get("time") or row.get("timestamp") or "")


@router.get("/operations/live")
def operations_live(period: str = Query("7d"), limit: int = Query(20, ge=1, le=200)) -> Dict[str, Any]:
    alerts = _sxdr16_alerts(period=period, limit=5000)
    cases = _sxdr16_light_cases()

    linked = [a for a in alerts if a.get("case_id")]
    unlinked = [a for a in alerts if not a.get("case_id")]
    high = [a for a in alerts if int(a.get("risk_score") or 0) >= 75]
    high_unlinked = [a for a in high if not a.get("case_id")]

    def compact_alert(a: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": a.get("id") or a.get("group_id"),
            "title_ar": a.get("title_ar"),
            "asset": a.get("asset"),
            "source": a.get("source"),
            "risk_score": a.get("risk_score"),
            "case_id": a.get("case_id"),
            "last_seen": a.get("last_seen") or a.get("updated_at") or a.get("first_seen"),
        }

    recent_alerts = sorted(alerts, key=_sxdr16_alert_time, reverse=True)[:limit]

    return _sxdr_apply_entity_contract({
        "type": "operations_live",
        "period": period,
        "generated_at": _sxdr16_now_iso(),
        "summary": {
            "cases": len(cases),
            "alerts": len(alerts),
            "linked_alerts": len(linked),
            "unlinked_alerts": len(unlinked),
            "high_alerts": len(high),
            "high_unlinked_alerts": len(high_unlinked),
            "hybrid_cases": sum(1 for c in cases if c.get("is_hybrid")),
        },
        "recent_alerts": [compact_alert(a) for a in recent_alerts],
        "active_cases": cases[:limit],
        "note_ar": "لقطة تشغيلية للعرض والتحقيق، مبنية على الفهارس الحالية ولا تنفذ أي إجراء استجابة.",
    })


@router.get("/operations/search")
def operations_search(
    q: str = Query(""),
    period: str = Query("7d"),
    source: str = Query(""),
    asset: str = Query(""),
    linked: str = Query("all"),
    case_id: str = Query(""),
    min_risk: int = Query(0, ge=0, le=100),
    limit: int = Query(200, ge=1, le=1000),
) -> Dict[str, Any]:
    alerts = _sxdr16_alerts(period=period, limit=5000)
    cases = _sxdr16_light_cases()

    q_norm = str(q or "").strip().lower()
    source_norm = str(source or "").strip().lower()
    asset_norm = str(asset or "").strip().lower()
    case_norm = str(case_id or "").strip()
    linked_norm = str(linked or "all").strip().lower()

    out = []
    for a in alerts:
        if q_norm and q_norm not in _sxdr16_text(a):
            continue
        if source_norm and source_norm not in str(a.get("source") or "").lower():
            continue
        if asset_norm and asset_norm not in str(a.get("asset") or "").lower():
            continue
        if case_norm and case_norm != str(a.get("case_id") or ""):
            continue
        if min_risk and int(a.get("risk_score") or 0) < min_risk:
            continue
        has_case = bool(a.get("case_id"))
        if linked_norm in {"linked", "true", "yes", "1"} and not has_case:
            continue
        if linked_norm in {"unlinked", "false", "no", "0"} and has_case:
            continue

        out.append(normalize_ops_entity({
            "id": a.get("id") or a.get("group_id"),
            "group_id": a.get("group_id") or a.get("id"),
            "title_ar": a.get("title_ar"),
            "asset": a.get("asset"),
            "asset_display": a.get("asset_display"),
            "asset_kind": a.get("asset_kind"),
            "entity_group": a.get("entity_group"),
            "internal_ip": a.get("internal_ip"),
            "external_observable": a.get("external_observable"),
            "agent_id": a.get("agent_id"),
            "status": a.get("status"),
            "connection_status": a.get("connection_status"),
            "source": a.get("source"),
            "classification": a.get("classification"),
            "risk_score": a.get("risk_score"),
            "signal_score": a.get("signal_score"),
            "noise_score": a.get("noise_score"),
            "count": a.get("count") or a.get("event_count"),
            "last_seen": a.get("last_seen") or a.get("updated_at") or a.get("first_seen"),
            "case_id": a.get("case_id"),
            "case_title_ar": a.get("case_title_ar"),
            "has_case": bool(a.get("case_id")),
        }))

    out = [x for x in out if not x.get("is_system_component")]
    out = sorted(out, key=lambda x: (int(x.get("risk_score") or 0), str(x.get("last_seen") or "")), reverse=True)

    matching_cases = []
    if q_norm or asset_norm or case_norm:
        for c in cases:
            txt = _sxdr16_text(c)
            if q_norm and q_norm not in txt:
                continue
            if asset_norm and asset_norm not in str(c.get("asset") or "").lower():
                continue
            if case_norm and case_norm not in {str(c.get("id") or ""), str(c.get("case_id") or "")}:
                continue
            c = normalize_ops_entity(c)
            if not c.get("is_system_component") and not _sxdr_is_weak_historical_case(c):
                matching_cases.append(c)
    linked_case_count = len({str(x.get("case_id") or "") for x in out if x.get("case_id")})

    return {
        "type": "operations_investigation_search",
        "period": period,
        "generated_at": _sxdr16_now_iso(),
        "filters": {
            "q": q,
            "source": source,
            "asset": asset,
            "linked": linked,
            "case_id": case_id,
            "min_risk": min_risk,
            "limit": limit,
        },
        "items": out[:limit],
        "total": len(out),
        "cases": matching_cases[:50],
        "summary": {
            "returned": min(len(out), limit),
            "total_matches": len(out),
            "linked": sum(1 for x in out if x.get("case_id")),
            "unlinked": sum(1 for x in out if not x.get("case_id")),
            "matching_cases": max(len(matching_cases), linked_case_count),
        },
    }


@router.get("/operations/cases/integrity")
def operations_cases_integrity(
    period: str = Query("7d"),
    limit: int = Query(5000, ge=1, le=5000),
    include_lab: bool = Query(False),
    force_registry: bool = Query(False),
) -> Dict[str, Any]:
    registry = _sxdr17_case_registry(period=period, force=force_registry)
    case_rows = registry.get("cases") if isinstance(registry.get("cases"), list) else []

    alert_payload = alerts_payload(period=period, include_telemetry=False, limit=limit, compact=True)
    alert_payload = _sxdr17_enrich_alerts_payload(alert_payload, period=period, include_lab=include_lab)
    alert_rows = alert_payload.get("items") or alert_payload.get("groups") or []
    if not isinstance(alert_rows, list):
        alert_rows = []

    alerts_by_case: Dict[str, List[Dict[str, Any]]] = {}
    linked_alerts = []
    unlinked_alerts = []

    for a in alert_rows:
        if not isinstance(a, dict):
            continue
        cid = a.get("case_id")
        if cid:
            linked_alerts.append(a)
            alerts_by_case.setdefault(str(cid), []).append(a)
        else:
            unlinked_alerts.append(a)

    case_summaries = []
    for c in case_rows:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("case_id") or c.get("id") or "")
        rows = alerts_by_case.get(cid, [])
        sources = sorted({str(x.get("source") or "").lower() for x in rows if x.get("source")})
        has_wazuh = "wazuh" in sources
        has_suricata = "suricata" in sources
        hybrid = bool(c.get("is_hybrid")) or (has_wazuh and has_suricata)
        case_summaries.append({
            "case_id": cid,
            "title_ar": c.get("title_ar"),
            "asset": c.get("asset"),
            "risk_score": c.get("risk_score"),
            "is_hybrid": hybrid,
            "linked_alerts": len(rows),
            "sources": sources,
            "wazuh_alerts": sum(1 for x in rows if str(x.get("source") or "").lower() == "wazuh"),
            "suricata_alerts": sum(1 for x in rows if str(x.get("source") or "").lower() == "suricata"),
            "group_ids": c.get("group_ids") if isinstance(c.get("group_ids"), list) else [],
        })

    high_unlinked = [
        {
            "id": a.get("id") or a.get("group_id"),
            "title_ar": a.get("title_ar"),
            "asset": a.get("asset"),
            "source": a.get("source"),
            "risk_score": a.get("risk_score"),
            "reason": "not_in_any_case_group_ids",
        }
        for a in unlinked_alerts
        if int(a.get("risk_score") or 0) >= 75
    ][:50]

    return {
        "type": "operations_case_alert_integrity",
        "period": period,
        "summary": {
            "cases": len(case_rows),
            "alerts": len(alert_rows),
            "linked_alerts": len(linked_alerts),
            "unlinked_alerts": len(unlinked_alerts),
            "hybrid_cases": sum(1 for x in case_summaries if x.get("is_hybrid")),
            "host_only_cases": sum(1 for x in case_summaries if "wazuh" in x.get("sources", []) and "suricata" not in x.get("sources", [])),
            "network_only_cases": sum(1 for x in case_summaries if "suricata" in x.get("sources", []) and "wazuh" not in x.get("sources", [])),
            "high_unlinked_alerts": len(high_unlinked),
        },
        "cases": case_summaries,
        "high_unlinked_alerts": high_unlinked,
        "case_linking": alert_payload.get("case_linking"),
        "registry": {
            "cases": len(registry.get("cases") or []),
            "links": len(registry.get("links") or {}),
            "cache": registry.get("cache"),
            "source_mtime": registry.get("source_mtime"),
        },
        "note_ar": "يستخدم هذا الفحص Case Registry كمصدر موحد لربط التنبيهات بالقضايا عبر group_ids.",
    }



def _sxdr18_now_iso() -> str:
    from datetime import datetime as _dt, timezone as _tz
    return _dt.now(_tz.utc).isoformat()


def _sxdr18_parse_time(value: Any):
    try:
        from datetime import datetime as _dt, timezone as _tz
        if not value:
            return None
        s = str(value).replace("Z", "+00:00")
        dt = _dt.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_tz.utc)
        return dt
    except Exception:
        return None


def _sxdr18_age_seconds(value: Any):
    try:
        from datetime import datetime as _dt, timezone as _tz
        dt = _sxdr18_parse_time(value)
        if not dt:
            return None
        return int((_dt.now(_tz.utc) - dt).total_seconds())
    except Exception:
        return None


def _sxdr18_file_stat(paths: List[str]) -> Dict[str, Any]:
    try:
        from pathlib import Path as _Path
        from datetime import datetime as _dt, timezone as _tz
        for raw in paths:
            fp = _Path(raw)
            if fp.exists():
                st = fp.stat()
                return {
                    "exists": True,
                    "path": str(fp),
                    "size_bytes": st.st_size,
                    "size_mb": round(st.st_size / 1024 / 1024, 3),
                    "mtime": _dt.fromtimestamp(st.st_mtime, _tz.utc).isoformat(),
                    "age_seconds": int((_dt.now(_tz.utc) - _dt.fromtimestamp(st.st_mtime, _tz.utc)).total_seconds()),
                }
    except Exception as e:
        return {"exists": False, "error": str(e)}
    return {"exists": False, "path": paths[0] if paths else ""}


def _sxdr18_current_alert_rows(period: str = "7d", limit: int = 5000) -> List[Dict[str, Any]]:
    try:
        payload = alerts_payload(period=period, include_telemetry=False, limit=limit, compact=True)
        if callable(globals().get("_sxdr17_enrich_alerts_payload")):
            payload = _sxdr17_enrich_alerts_payload(payload, period=period, include_lab=False)
        elif callable(globals().get("_sxdr16b_filter_lab_payload")):
            payload = _sxdr16b_filter_lab_payload(payload, include_lab=False)
        rows = payload.get("items") or payload.get("groups") or []
        return [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    except Exception as e:
        try:
            logger.warning("phase18 current alert rows failed: %s", e)
        except Exception:
            pass
        return []


def _sxdr18_current_registry(period: str = "7d") -> Dict[str, Any]:
    try:
        if callable(globals().get("_sxdr17_case_registry")):
            return _sxdr17_case_registry(period=period, force=False)
    except Exception as e:
        try:
            logger.warning("phase18 registry read failed: %s", e)
        except Exception:
            pass
    return {}


@router.get("/operations/runtime/freshness")
def operations_runtime_freshness(period: str = Query("7d"), limit: int = Query(300, ge=1, le=1000)) -> Dict[str, Any]:
    safe_limit = _sxdr_clamp_limit(limit, 300, 1000)
    cache_key = f"operations_runtime_freshness:{period}:{safe_limit}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        rows = _sxdr18_current_alert_rows(period=period, limit=safe_limit)
        registry = _sxdr_registry_file_snapshot() or _sxdr18_current_registry(period=period)
    except Exception:
        last_good = _sxdr_last_good_get(cache_key)
        if isinstance(last_good, dict):
            return last_good
        raise

    by_source: Dict[str, Dict[str, Any]] = {}
    latest_seen = ""

    for row in rows:
        src = str(row.get("source") or "unknown").lower()
        last = row.get("last_seen") or row.get("updated_at") or row.get("first_seen") or row.get("timestamp") or ""
        if last and str(last) > latest_seen:
            latest_seen = str(last)

        entry = by_source.setdefault(src, {"groups": 0, "events": 0, "latest_seen": "", "latest_age_seconds": None})
        entry["groups"] += 1
        try:
            entry["events"] += int(row.get("count") or row.get("event_count") or 1)
        except Exception:
            entry["events"] += 1
        if last and str(last) > str(entry.get("latest_seen") or ""):
            entry["latest_seen"] = str(last)
            entry["latest_age_seconds"] = _sxdr18_age_seconds(last)

    operations_index = _sxdr18_file_stat([
        "/app/data/operations_standard_index.json",
        "data/operations_standard_index.json",
        "core-system/data/operations_standard_index.json",
    ])
    case_registry_file = _sxdr18_file_stat([
        "/app/data/operations_case_registry.json",
        "data/operations_case_registry.json",
        "core-system/data/operations_case_registry.json",
    ])
    light_cases = _sxdr18_file_stat([
        "/app/data/operations_cases_list_index.json",
        "data/operations_cases_list_index.json",
        "core-system/data/operations_cases_list_index.json",
    ])
    suricata_eve = _sxdr18_file_stat([
        "/var/log/suricata/eve.json",
        "/app/data/suricata-logs/eve.json",
        "data/suricata-logs/eve.json",
    ])

    linked_rows = sum(1 for x in rows if x.get("case_id"))
    high_unlinked = sum(1 for x in rows if int(x.get("risk_score") or 0) >= 75 and not x.get("case_id"))

    warnings = []
    if not registry.get("cases"):
        warnings.append("case_registry_empty")
    if len(rows) == 0:
        warnings.append("no_visible_alert_groups")
    if high_unlinked:
        warnings.append("high_unlinked_alerts")
    if operations_index.get("exists") and operations_index.get("age_seconds") is not None and operations_index.get("age_seconds") > 3600:
        warnings.append("operations_index_older_than_1h")
    if suricata_eve.get("exists") and suricata_eve.get("size_mb", 0) > 250:
        warnings.append("suricata_eve_large")

    readiness_score = 100
    if "case_registry_empty" in warnings:
        readiness_score -= 25
    if "no_visible_alert_groups" in warnings:
        readiness_score -= 20
    if "high_unlinked_alerts" in warnings:
        readiness_score -= 20
    if "operations_index_older_than_1h" in warnings:
        readiness_score -= 10
    if "suricata_eve_large" in warnings:
        readiness_score -= 10
    readiness_score = max(0, readiness_score)

    if readiness_score >= 85:
        status = "ready"
        status_ar = "جاهز للتشغيل"
    elif readiness_score >= 60:
        status = "attention"
        status_ar = "يحتاج متابعة"
    else:
        status = "not_ready"
        status_ar = "غير جاهز للاختبار"

    payload = {
        "type": "operations_runtime_freshness",
        "period": period,
        "generated_at": _sxdr18_now_iso(),
        "status": status,
        "status_ar": status_ar,
        "readiness_score": readiness_score,
        "warnings": warnings,
        "summary": {
            "visible_alert_groups": len(rows),
            "linked_alert_groups": linked_rows,
            "unlinked_alert_groups": len(rows) - linked_rows,
            "high_unlinked_alerts": high_unlinked,
            "case_registry_cases": len(registry.get("cases") or []),
            "case_registry_links": len(registry.get("links") or {}),
            "latest_alert_seen": latest_seen,
            "latest_alert_age_seconds": _sxdr18_age_seconds(latest_seen),
        },
        "sources": by_source,
        "files": {
            "operations_index": operations_index,
            "case_registry": case_registry_file,
            "light_cases": light_cases,
            "suricata_eve": suricata_eve,
        },
        "registry_cache": registry.get("cache"),
        "note_ar": "هذه الصفحة تقيس جاهزية التشغيل واتساق البيانات ولا تنفذ أي إجراء استجابة.",
    }
    _sxdr_last_good_set(cache_key, payload)
    return _sxdr_perf_cache_set(cache_key, payload, ttl=10)


@router.get("/operations/assets/identity-map")
def operations_assets_identity_map(
    period: str = Query("7d"),
    limit: int = Query(80, ge=1, le=300),
    offset: int = Query(0, ge=0),
) -> Dict[str, Any]:
    safe_limit = _sxdr_clamp_limit(limit, 80, 300)
    safe_offset = max(0, int(offset or 0))
    scan_limit = min(max(safe_limit + safe_offset, 120), _sxdr_perf_setting_int("alerts_max_scan_limit", 1000) or 1000)
    cache_key = f"operations_assets_identity_map:{period}:{safe_limit}:{safe_offset}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached

    try:
        historical_payloads = _sxdr_historical_index_payloads(period=period)
        rows: List[Dict[str, Any]] = []
        for payload in historical_payloads:
            for item in payload.get("groups") or payload.get("items") or []:
                if isinstance(item, dict) and _sxdr_in_period(item, period):
                    rows.append(item)
                if len(rows) >= scan_limit:
                    break
            if len(rows) >= scan_limit:
                break
        registry = _sxdr_registry_file_snapshot() or _sxdr18_current_registry(period=period)
    except Exception:
        last_good = _sxdr_last_good_get(cache_key)
        if isinstance(last_good, dict):
            return last_good
        raise
    assets: Dict[str, Dict[str, Any]] = {}
    external_map: Dict[str, Dict[str, Any]] = {}
    wazuh_agents = _sxdr_wazuh_agent_inventory(period=period)
    ip_to_wazuh_agent = {
        str(agent.get("ip") or "").strip(): str(agent.get("name") or "").strip()
        for agent in wazuh_agents
        if str(agent.get("ip") or "").strip() and str(agent.get("name") or "").strip()
    }
    registered_ip_to_asset = _sxdr_identity_ip_map()
    ip_to_known_asset = {**registered_ip_to_asset, **ip_to_wazuh_agent}
    watchlist_values = _sxdr_watchlist_asset_values()

    def _asset_kind(asset: str, row: Dict[str, Any] | None = None) -> str:
        row = row or {}
        declared = str(row.get("asset_kind") or row.get("target_type") or "").strip()
        if declared in {"internal_asset", "internal_ip", "internal_ip_mapped", "external_observable", "external_ip"}:
            return "external_observable" if declared == "external_ip" else declared
        kind = _sxdr_ip_kind(asset)
        if kind == "external":
            return "external_observable"
        if kind == "internal":
            return "internal_ip"
        return "internal_asset"

    def _base_asset(asset: str, kind: str) -> Dict[str, Any]:
        label = "مؤشر خارجي" if kind == "external_observable" else ("IP داخلي" if kind == "internal_ip" else "أصل داخلي")
        return {
            "asset": asset,
            "asset_display": asset,
            "asset_kind": kind,
            "target_type": kind,
            "asset_label_ar": label,
            "identity_mapped": kind == "internal_ip_mapped",
            "sources": [],
            "alert_groups": 0,
            "case_ids": [],
            "ips": [],
            "agent_ids": [],
            "latest_seen": "",
            "risk_max": 0,
            "response_count": 0,
            "watchlisted": False,
            "linked_alert_groups": 0,
            "unlinked_alert_groups": 0,
        }

    def touch(asset: str, row: Dict[str, Any] | None = None, source_hint: str = "") -> Dict[str, Any]:
        clean = str(asset or "").strip() or "unknown"
        mapped_internal_ip = ""
        if _sxdr_ip_kind(clean) == "internal" and clean in ip_to_known_asset:
            mapped_internal_ip = clean
            clean = ip_to_known_asset[clean]
            row = dict(row or {})
            row["asset_kind"] = "internal_asset"
            row["asset_display"] = clean
            row["asset"] = clean
            row["internal_ip"] = mapped_internal_ip
            row["identity_mapped"] = True
        kind = _asset_kind(clean, row)
        store = external_map if kind == "external_observable" else assets
        item = store.setdefault(clean, _base_asset(clean, kind))
        if mapped_internal_ip and mapped_internal_ip not in item["ips"]:
            item["ips"].append(mapped_internal_ip)
        if mapped_internal_ip:
            item["internal_ip"] = mapped_internal_ip
            item["identity_mapped"] = True
        elif kind == "internal_ip":
            item["internal_ip"] = clean
        elif kind == "external_observable":
            item["external_observable"] = clean
        else:
            item["internal_asset"] = clean
        src = str(source_hint or (row or {}).get("source") or "historical").strip() or "historical"
        if src == "manual_override":
            src = "identity_map"
        if src not in item["sources"]:
            item["sources"].append(src)
        return item

    def merge_row(row: Dict[str, Any], source_hint: str = "historical", is_case: bool = False) -> None:
        if not isinstance(row, dict):
            return
        row = dict(row)
        for k, v in _sxdr_identity_fields(row).items():
            if v is not None and row.get(k) in (None, ""):
                row[k] = v
        asset = str(row.get("asset_display") or row.get("asset") or row.get("agent") or row.get("raw_asset") or row.get("name") or "").strip()
        if not asset or asset.lower() in {"unknown", "unknown-target", "-"}:
            return
        if _sxdr_ip_kind(asset) == "internal" and asset in ip_to_known_asset:
            row["internal_ip"] = asset
            row["asset_kind"] = "internal_asset"
            row["asset_display"] = ip_to_known_asset[asset]
            row["asset"] = ip_to_known_asset[asset]
            row["identity_mapped"] = True
            asset = ip_to_known_asset[asset]
        if _sxdr_skip_asset_value(asset):
            return
        a = touch(asset, row, source_hint=source_hint)
        if not is_case:
            a["alert_groups"] += 1
        if source_hint == "response_history":
            a["response_count"] += 1
        cid = row.get("case_id") or row.get("id") if is_case else row.get("case_id")
        if cid and cid not in a["case_ids"]:
            a["case_ids"].append(cid)
        if row.get("case_id") or is_case:
            a["linked_alert_groups"] += 1
        elif not is_case:
            a["unlinked_alert_groups"] += 1
        for k in ("src_ip", "dest_ip", "ip", "agent_ip", "internal_ip"):
            v = row.get(k)
            if v and str(v) not in a["ips"]:
                a["ips"].append(str(v))
        for k in ("agent_id", "agentId"):
            v = row.get(k)
            if v and str(v) not in a["agent_ids"]:
                a["agent_ids"].append(str(v))
        last = _sxdr_event_time_value(row)
        if last and str(last) > str(a["latest_seen"] or ""):
            a["latest_seen"] = str(last)
        try:
            a["risk_max"] = max(int(a["risk_max"] or 0), int(row.get("risk_score") or row.get("risk") or 0))
        except Exception:
            pass
        if asset in watchlist_values or any(ip in watchlist_values for ip in (a.get("ips") or [])):
            a["watchlisted"] = True

    def merge_inventory(item: Dict[str, Any], source_hint: str = "identity") -> None:
        if not isinstance(item, dict):
            return
        name = str(item.get("name") or item.get("asset") or "").strip()
        if not name:
            return
        if _sxdr_skip_asset_value(name):
            return
        a = touch(name, {"asset_kind": "internal_asset" if _sxdr_ip_kind(name) == "invalid" else _asset_kind(name)}, source_hint=source_hint)
        a["alert_groups"] = max(int(a.get("alert_groups") or 0), int(item.get("events") or 0))
        for ip in item.get("known_ips") or item.get("ips") or []:
            ip_text = str(ip or "").strip()
            if ip_text and ip_text not in a["ips"]:
                a["ips"].append(ip_text)
        for aid in item.get("agent_ids") or []:
            aid_text = str(aid or "").strip()
            if aid_text and aid_text not in a["agent_ids"]:
                a["agent_ids"].append(aid_text)
        last = str(item.get("last_seen") or item.get("updated_at") or "")
        if last and last > str(a.get("latest_seen") or ""):
            a["latest_seen"] = last

    def merge_wazuh_agent(agent: Dict[str, Any]) -> None:
        name = str(agent.get("name") or "").strip()
        if not name:
            return
        a = touch(name, {"asset_kind": "internal_asset"}, source_hint="wazuh_agent_inventory")
        a["asset"] = name
        a["asset_display"] = name
        a["asset_kind"] = "internal_asset"
        a["target_type"] = "internal_asset"
        a["asset_label_ar"] = "أصل داخلي"
        a["internal_asset"] = name
        agent_id = str(agent.get("id") or "").strip()
        if agent_id and agent_id not in a["agent_ids"]:
            a["agent_ids"].insert(0, agent_id)
        a["agent_id"] = agent_id or a.get("agent_id") or ""
        ip = str(agent.get("ip") or "").strip()
        if ip and ip not in a["ips"]:
            a["ips"].insert(0, ip)
        if ip:
            a["ip"] = ip
            a["known_ips"] = sorted(set((a.get("known_ips") or []) + [ip]))
        a["status"] = agent.get("status") or a.get("status") or ""
        a["connection_status"] = agent.get("status") or a.get("connection_status") or ""
        a["last_keepalive"] = agent.get("lastKeepAlive") or a.get("last_keepalive") or ""
        if a["last_keepalive"] and str(a["last_keepalive"]) > str(a.get("latest_seen") or ""):
            a["latest_seen"] = str(a["last_keepalive"])
        a["wazuh_agent"] = {k: agent.get(k) for k in ("id", "name", "ip", "status", "lastKeepAlive", "version") if agent.get(k) is not None}
        if name in watchlist_values or ip in watchlist_values:
            a["watchlisted"] = True

    for agent in wazuh_agents:
        merge_wazuh_agent(agent)

    for row in rows:
        merge_row(row, source_hint=str(row.get("source") or "live_alert"), is_case=False)

    for c in registry.get("cases") or []:
        merge_row(c, source_hint="case_registry", is_case=True)

    for payload_index, payload in enumerate(historical_payloads):
        source_hint = "historical_index" if payload_index else "live_index"
        for item in payload.get("inventory") or []:
            merge_inventory(item, source_hint=source_hint)
        for item in payload.get("cases") or []:
            if isinstance(item, dict) and _sxdr_in_period(item, period):
                merge_row(item, source_hint=source_hint, is_case=True)
        for item in payload.get("groups") or payload.get("items") or []:
            if isinstance(item, dict) and _sxdr_in_period(item, period):
                merge_row(item, source_hint=source_hint, is_case=False)

    for row in _sxdr_response_state_rows(period=period):
        merge_row(row, source_hint="response_history", is_case=True)

    for registered_name in sorted(_sxdr_registered_endpoint_names()):
        if registered_name and not _sxdr_is_system_component(registered_name):
            item = touch(registered_name, {"asset_kind": "internal_asset", "entity_group": "registered_endpoint"}, source_hint="identity_map")
            item["entity_group"] = "registered_endpoint"
            item["status"] = item.get("status") or "disconnected"
            item["connection_status"] = item.get("connection_status") or item["status"]

    out = list(assets.values())

    for item in out:
        if isinstance(item, dict) and isinstance(item.get("sources"), list):
            item["sources"] = ["identity_map" if str(x) == "manual_override" else x for x in item["sources"]]

    def _entity_group(item: Dict[str, Any]) -> str:
        kind = str(item.get("asset_kind") or "").strip()
        sources = {str(x).lower() for x in (item.get("sources") or [])}
        has_wazuh_agent = "wazuh_agent_inventory" in sources or "wazuh" in sources or bool(item.get("agent_id") or item.get("agent_ids"))
        if kind == "external_observable":
            return "external_observable"
        if kind in {"internal_ip", "internal_ip_mapped"}:
            return "managed_endpoint" if kind == "internal_ip_mapped" and has_wazuh_agent else "internal_ip_unmapped"
        if kind == "internal_asset" and has_wazuh_agent:
            return "managed_endpoint"
        return "custom_asset"

    for item in out:
        if isinstance(item, dict):
            item["entity_group"] = _entity_group(item)
            item.update(normalize_ops_entity(item))
    for item in external_map.values():
        if isinstance(item, dict):
            item["entity_group"] = "external_observable"
            item.update(normalize_ops_entity(item))

    # Keep the Assets page focused on internal assets/endpoints.
    # Public IPs seen only by Suricata are network observables, not managed assets.
    def _is_public_ip_asset(value: Any) -> bool:
        try:
            import ipaddress as _ipaddress
            ip = _ipaddress.ip_address(str(value or "").strip())
            return not (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            )
        except Exception:
            return False

    def _is_external_network_observable(item: Dict[str, Any]) -> bool:
        sources = {str(x).lower() for x in (item.get("sources") or [])}
        asset_name = str(item.get("asset") or "")
        agent_ids = item.get("agent_ids") or []

        return (
            _is_public_ip_asset(asset_name)
            and sources == {"suricata"}
            and not agent_ids
        )

    external_seen: Dict[str, Dict[str, Any]] = {}
    for item in list(external_map.values()) + [x for x in out if _is_external_network_observable(x)]:
        if isinstance(item, dict):
            external_seen[str(item.get("asset") or item.get("external_observable") or "")] = item
    external_observables = [x for k, x in external_seen.items() if k]
    for item in external_observables:
        if isinstance(item, dict):
            item["entity_group"] = "external_observable"
            item.update(normalize_ops_entity(item))
    out = [x for x in out if not _is_external_network_observable(x)]
    out = [x for x in out if not x.get("is_system_component")]
    external_observables = [x for x in external_observables if not x.get("is_system_component")]

    out.sort(key=lambda x: (int(x.get("risk_max") or 0), int(x.get("alert_groups") or 0)), reverse=True)
    external_observables.sort(key=lambda x: (int(x.get("risk_max") or 0), int(x.get("alert_groups") or 0)), reverse=True)

    total = len(out)
    external_total = len(external_observables)
    paged = out[safe_offset:safe_offset + safe_limit]
    payload = {
        "type": "operations_asset_identity_map",
        "period": period,
        "generated_at": _sxdr18_now_iso(),
        "scope": "internal_assets",
        "items": paged,
        "external_observables": external_observables[: min(50, safe_limit)],
        "total": total,
        "count": len(paged),
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": safe_offset + len(paged) < total,
        "next_offset": safe_offset + len(paged) if safe_offset + len(paged) < total else None,
        "summary": {
            "assets": total,
            "with_cases": sum(1 for x in out if x.get("case_ids")),
            "with_multiple_sources": sum(1 for x in out if len(x.get("sources") or []) > 1),
            "external_observables": external_total,
            "scan_limit": scan_limit,
        },
        "note_ar": "هذه الخريطة تعرض الأصول الداخلية فقط. عناوين IP الخارجية من Suricata تحفظ كمؤشرات شبكة وليست كأجهزة مُدارة.",
    }
    if out:
        top_asset = out[0]
        key = f"{top_asset.get('asset')}:{top_asset.get('latest_seen')}:{top_asset.get('risk_max')}"
        _sxdr_publish_live_once("asset_updated", key, {
            "id": str(top_asset.get("asset") or "asset"),
            "asset": top_asset.get("asset"),
            "ip": (top_asset.get("ips") or [None])[0],
            "status": top_asset.get("status") or "active",
            "sources": top_asset.get("sources") or [],
            "last_seen": top_asset.get("latest_seen"),
            "asset_kind": "internal_asset",
            "summary": top_asset.get("asset"),
        }, ttl=30)
    _sxdr_last_good_set(cache_key, payload)
    return _sxdr_perf_cache_set(cache_key, payload, ttl=120)


@router.get("/operations/retention/status")
def operations_retention_status() -> Dict[str, Any]:
    from pathlib import Path as _Path
    roots = [
        _Path("/app/data"),
        _Path("/var/log/suricata"),
        _Path("data"),
        _Path("core-system/data"),
    ]

    files = []
    total_bytes = 0
    for root in roots:
        try:
            if not root.exists():
                continue
            for fp in root.rglob("*"):
                try:
                    if fp.is_file():
                        st = fp.stat()
                        total_bytes += st.st_size
                        if (
                            st.st_size > 10 * 1024 * 1024
                            or "archive" in str(fp)
                            or fp.name.endswith(".bak")
                            or fp.name.endswith(".json")
                        ):
                            files.append({
                                "path": str(fp),
                                "size_bytes": st.st_size,
                                "size_mb": round(st.st_size / 1024 / 1024, 3),
                            })
                except Exception:
                    continue
        except Exception:
            continue

    files.sort(key=lambda x: x.get("size_bytes", 0), reverse=True)
    return {
        "type": "operations_retention_status",
        "generated_at": _sxdr18_now_iso(),
        "summary": {
            "total_visible_bytes": total_bytes,
            "total_visible_mb": round(total_bytes / 1024 / 1024, 3),
            "tracked_files": len(files),
            "large_files": sum(1 for x in files if x.get("size_bytes", 0) > 100 * 1024 * 1024),
        },
        "files": files[:80],
        "note_ar": "حالة التخزين تساعد على منع تضخم سجلات التشغيل أثناء الاختبارات المتكررة.",
    }


@router.get("/operations/cases")
def operations_cases(
    period: str = Query("7d"),
    limit: int = Query(100, ge=1, le=1000),
    include_closed: bool = Query(False),
    include_historical: bool = Query(False),
    include_archive: bool = Query(False),
    filter: str = Query(""),
) -> Dict[str, Any]:
    # Phase 12E/03: index-backed and short-cache protected for smooth UI navigation.
    safe_limit = _sxdr_clamp_limit(limit, 100, 300)
    normalized_filter = str(filter or "").strip().lower()
    show_historical = bool(include_historical or include_archive or normalized_filter in {"history", "historical", "archive"})
    show_closed = bool(include_closed or normalized_filter in {"closed", "resolved", "archive", "history", "historical"})
    cache_key = f"operations_cases:{period}:{safe_limit}:{show_closed}:{show_historical}:{normalized_filter}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached
    projection_meta: Dict[str, Any] = {}

    try:
        historical_rows = _sxdr_historical_case_rows(period=period, limit=safe_limit)
        quick_cases = historical_rows
        payload = {
            "type": "operations_cases",
            "period": period,
            "generated_at": now_iso(),
            "items": quick_cases,
            "total": len(quick_cases),
            "cache": {"status": "index-live-merge", "target_ms": 300, "rebuild_skipped": True},
        } if quick_cases else {}
        if not payload:
            payload = _cases_from_index(period=period, limit=safe_limit)
        if not payload:
            payload = _cases_from_live_projection(period=period, limit=safe_limit)
        if not payload:
            payload = _cases_from_linked_alerts(period=period, limit=safe_limit)
        if not payload:
            payload = _cases_from_index_file_direct(period=period, limit=safe_limit)
        if not payload:
            payload = fast_cases_payload(period=period, limit=safe_limit)
        if isinstance(payload, dict) and int(payload.get("total") or 0) == 0:
            linked = _cases_from_linked_alerts(period=period, limit=safe_limit)
            if linked:
                payload = linked
    except Exception:
        last_good = _sxdr_last_good_get(cache_key)
        if isinstance(last_good, dict):
            return last_good
        raise

    if isinstance(payload, dict):
        rows = payload.get("items") if isinstance(payload.get("items"), list) else []
        payload = dict(payload)
        if projection_meta:
            payload["projection_cache"] = projection_meta
        merged: Dict[str, Dict[str, Any]] = {}
        state = call(st, "read_state", default={})
        case_states = state.get("case_states") if isinstance(state, dict) and isinstance(state.get("case_states"), dict) else {}
        index_rows = items(_cases_from_index(period=period, limit=safe_limit))
        for row in list(rows) + index_rows + historical_rows:
            if not isinstance(row, dict):
                continue
            stable = dict(row)
            for k, v in _sxdr_identity_fields(stable).items():
                if v is not None and stable.get(k) in (None, ""):
                    stable[k] = v
            host, net = _sxdr_host_network_counts(stable)
            stable["host_groups"] = host
            stable["network_groups"] = net
            stable["is_hybrid"] = bool(host > 0 and net > 0)
            stable["confidence_score"] = stable.get("confidence_score") if stable.get("confidence_score") is not None else 0
            stable["readiness_score"] = stable.get("readiness_score") if stable.get("readiness_score") is not None else 0
            cid = str(stable.get("case_id") or stable.get("id") or stable.get("asset") or "").strip()
            if not cid:
                continue
            case_state = case_states.get(cid)
            if isinstance(case_state, dict):
                stable.update({k: v for k, v in case_state.items() if v is not None})
            stable["historical_case"] = bool(stable.get("historical_case") or _sxdr_is_weak_historical_case(stable))
            old = merged.get(cid) or {}

            def case_quality(row: Dict[str, Any]) -> tuple[int, str]:
                host_count, net_count = _sxdr_host_network_counts(row)
                response_count = len(row.get("response_items") or row.get("recommended_responses") or row.get("possible_guarded_responses") or [])
                return (
                    int(row.get("risk_score") or row.get("risk") or 0)
                    + (250 if bool(row.get("is_hybrid")) or (host_count > 0 and net_count > 0) else 0)
                    + (60 if host_count > 0 else 0)
                    + (60 if net_count > 0 else 0)
                    + min(response_count, 10) * 10
                    - (200 if _sxdr_is_weak_historical_case(row) else 0),
                    _sxdr_event_time_value(row),
                )

            if not old or case_quality(stable) >= case_quality(old):
                merged[cid] = {**old, **stable}
            else:
                merged[cid] = {**stable, **old}

        def is_closed_case(row: Dict[str, Any]) -> bool:
            return str(row.get("status") or "").strip().lower() in {"closed", "resolved"} or bool(row.get("closed_at"))

        def is_weak_historical_for_default(row: Dict[str, Any]) -> bool:
            host_count, net_count = _sxdr_host_network_counts(row)
            response_count = len(row.get("response_items") or row.get("recommended_responses") or row.get("possible_guarded_responses") or [])
            historical = bool(row.get("historical_case") or row.get("derived") or row.get("historical") or row.get("fallback"))
            weak_title = str(row.get("title_ar") or row.get("title") or "").strip().startswith("قضية مرتبطة بـ")
            return int(row.get("risk_score") or row.get("risk") or 0) <= 60 and host_count == 0 and net_count == 0 and response_count == 0 and (historical or weak_title)

        visible_cases = []
        for case in merged.values():
            if not show_closed and is_closed_case(case):
                continue
            if not show_historical and is_weak_historical_for_default(case):
                continue
            visible_cases.append(normalize_ops_entity(case))
        visible_cases = [x for x in visible_cases if not x.get("is_system_component")]
        merged_rows = sorted(visible_cases, key=lambda x: (int(x.get("risk_score") or 0), _sxdr_event_time_value(x)), reverse=True)[:safe_limit]
        payload["items"] = merged_rows
        payload["total"] = len(visible_cases)
        payload["limit"] = safe_limit
        _sxdr_last_good_set(cache_key, payload)

    return _sxdr_perf_cache_set(cache_key, payload, ttl=90)


@router.get("/operations/cases/{case_id}/timeline")
def operations_case_timeline(case_id: str, period: str = Query("7d"), limit: int = Query(200, ge=1, le=1000)) -> Dict[str, Any]:
    data = case_detail_payload(case_id=case_id, period=period)
    if callable(globals().get("_runtime_attach_compact_alert_groups_phase13d")):
        data = _runtime_attach_compact_alert_groups_phase13d(data, case_id=case_id, period=period)

    case = data.get("case") if isinstance(data, dict) and isinstance(data.get("case"), dict) else data if isinstance(data, dict) else {}
    groups = case.get("groups") if isinstance(case, dict) and isinstance(case.get("groups"), list) else []

    timeline = []
    for g in groups:
        if not isinstance(g, dict):
            continue
        timeline.append({
            "time": g.get("last_seen") or g.get("updated_at") or g.get("first_seen") or g.get("time"),
            "id": g.get("id") or g.get("group_id"),
            "title_ar": g.get("title_ar"),
            "source": g.get("source"),
            "asset": g.get("asset") or case.get("asset"),
            "risk_score": g.get("risk_score"),
            "classification": g.get("classification"),
            "count": g.get("count") or g.get("event_count"),
            "case_id": case.get("case_id") or case.get("id") or case_id,
        })

    timeline = sorted(timeline, key=lambda x: str(x.get("time") or ""), reverse=True)

    return {
        "type": "operations_case_timeline",
        "case_id": case_id,
        "asset": case.get("asset") if isinstance(case, dict) else None,
        "generated_at": _sxdr16_now_iso(),
        "items": timeline[:limit],
        "total": len(timeline),
        "sources": sorted({str(x.get("source") or "") for x in timeline if x.get("source")}),
    }


@router.get("/operations/cases/{case_id}")
def operations_case_detail(case_id: str, period: str = Query("7d")) -> Dict[str, Any]:
    data = case_detail_payload(case_id=case_id, period=period)
    try:
        data = _runtime_attach_compact_alert_groups_phase13d(data, case_id=case_id, period=period)
    except Exception as e:
        try:
            logger.warning("phase13d case detail attach failed: %s", e)
        except Exception:
            pass
    if isinstance(data, dict):
        out = dict(data)
        case = out.get("case") if isinstance(out.get("case"), dict) else out
        stable = _sxdr_stabilize_case_row(case)
        try:
            state = call(st, "read_state", default={})
            case_states = state.get("case_states") if isinstance(state, dict) and isinstance(state.get("case_states"), dict) else {}
            case_state = case_states.get(str(case_id))
            if isinstance(case_state, dict):
                stable.update({k: v for k, v in case_state.items() if v is not None})
        except Exception:
            pass
        out["case"] = stable
        for key, value in stable.items():
            out.setdefault(key, value)
        return _sxdr_apply_entity_contract(out)
    return data

@router.post("/operations/cases/{case_id}/close")
def operations_case_close(case_id: str, body: Dict[str, Any] = Body(default_factory=dict), user=Depends(require_permission("manage_cases", "execute_response"))) -> Dict[str, Any]:
    data = call(st, "close_case", case_id=case_id, body=body, default=None)
    if isinstance(data, dict):
        return data
    actor = actor_from_user(user)
    reason = str(body.get("reason") or body.get("closure_reason") or "closed_by_user").strip()
    note = str(body.get("note") or body.get("closure_note") or "").strip()
    closed_at = now_iso()
    state = call(st, "read_state", default={})
    if not isinstance(state, dict):
        state = {}
    case_states = state.setdefault("case_states", {})
    if not isinstance(case_states, dict):
        case_states = {}
        state["case_states"] = case_states
    current = case_states.get(case_id) if isinstance(case_states.get(case_id), dict) else {}
    current.update({
        "id": case_id,
        "case_id": case_id,
        "status": "closed",
        "closed_at": closed_at,
        "closed_by": actor,
        "closure_reason": reason,
        "closure_note": note,
        "updated_at": closed_at,
    })
    case_states[case_id] = current
    call(st, "write_state", state, default=None)
    call(st, "append_audit", {
        "type": "case.close",
        "case_id": case_id,
        "status": "closed",
        "actor": actor,
        "reason": reason,
        "note": note,
        "at": closed_at,
    }, default=None)
    _sxdr_perf_cache_clear("operations_cases:")
    _sxdr_perf_cache_clear("operations_response:")
    return {"ok": True, "case_id": case_id, "status": "closed", "closed_at": closed_at, "closed_by": actor, "closure_reason": reason, "closure_note": note, "mode": "local-state"}


@router.get("/operations/response")
def operations_response(period: str = Query("7d"), case_id: str = Query("")) -> Dict[str, Any]:
    cache_key = f"operations_response:{period}:{case_id or 'all'}"
    cached = _sxdr_perf_cache_get(cache_key)
    if cached is not None:
        return cached
    return _sxdr_perf_cache_set(cache_key, _sxdr_ops_contract(response_payload(period=period, case_id=case_id), kind="response"), ttl=8)


@router.get("/operations/response/state")
def operations_response_state(period: str = Query("7d")) -> Dict[str, Any]:
    data = call(st, "response_state", period=period, default=None)
    if isinstance(data, dict):
        return data
    return {"type": "response_state", "items": items(response_payload(period=period)), "asset_state": {}}


@router.get("/operations/response/capabilities")
def operations_response_capabilities() -> Dict[str, Any]:
    data = call(st, "response_capabilities", default=None)
    if isinstance(data, dict):
        return data
    return {
        "type": "response_capabilities",
        "wazuh_api": "unknown",
        "supported_actions": [
            {"id": "add_watchlist", "level": "safe", "mode": "local-state"},
            {"id": "collect_evidence", "level": "safe", "mode": "wazuh-if-available"},
            {"id": "check_agent", "level": "safe", "mode": "wazuh-if-available"},
            {"id": "run_full_scan", "level": "guarded", "mode": "requires-approval"},
            {"id": "isolate_endpoint", "level": "dangerous", "mode": "requires-confirmation"},
        ],
    }


@router.post("/operations/response/{decision_id}")
def operations_response_action(decision_id: str, body: Dict[str, Any] = Body(default_factory=dict), user=Depends(require_permission("execute_response"))) -> Dict[str, Any]:
    try:
        from app.operations.response_executor import execute_response
        safe_body = dict(body or {})
        safe_body["actor"] = actor_from_user(user)
        result = execute_response(decision_id=decision_id, body=safe_body)
        if isinstance(result, dict) and not result.get("ok") and result.get("status_code"):
            raise HTTPException(status_code=int(result.get("status_code")), detail=result.get("detail") or "response execution failed")
        return result
    except HTTPException:
        raise
    except Exception as e:
        # Safe fallback: do not execute unknown actions silently.
        return {
            "ok": False,
            "decision_id": decision_id,
            "status": "executor_error",
            "error": str(e),
            "message_ar": "تعذر تنفيذ الاستجابة بسبب خطأ في منفذ الاستجابة.",
        }


@router.get("/operations/assets/inventory")
def operations_assets_inventory(period: str = Query("7d")) -> Dict[str, Any]:
    data = call(st, "assets_inventory", period=period, default=None)
    if data is None:
        data = call(st, "asset_inventory", period=period, default=None)
    if isinstance(data, dict):
        return data

    top_assets = []
    snap = snapshot_payload(period=period)
    for a in items(snap.get("alerts")):
        name = s(a.get("asset") or a.get("target"))
        if name and name not in {x.get("name") for x in top_assets}:
            top_assets.append({"name": name, "known_ips": [], "sources": a.get("sources") or [a.get("source")], "confidence": 50})

    return {"type": "operations_asset_inventory", "items": top_assets, "total": len(top_assets), "identity_review": []}


@router.get("/operations/identity/review")
def operations_identity_review(period: str = Query("7d")) -> Dict[str, Any]:
    data = call(st, "identity_review", period=period, default=None)
    if isinstance(data, dict):
        return data
    inv = operations_assets_inventory(period=period)
    return {"type": "operations_identity_review", "items": inv.get("identity_review") or [], "total": len(inv.get("identity_review") or [])}


@router.get("/operations/admin-final")
def operations_admin_final(period: str = Query("7d")) -> Dict[str, Any]:
    return admin_final_payload(period=period)


@router.get("/operations/admin")
def operations_admin(period: str = Query("7d")) -> Dict[str, Any]:
    return admin_final_payload(period=period)


@router.get("/operations/reports/case/{case_id}")
def operations_report_case(case_id: str, period: str = Query("7d")) -> Dict[str, Any]:
    detail = case_detail_payload(case_id=case_id, period=period)

    case_obj = detail.get("case") or detail.get("effective_case") or {}
    timeline = detail.get("timeline") or detail.get("evidence_timeline") or []
    wazuh_context = detail.get("wazuh_context") or {}
    suricata_context = detail.get("suricata_context") or {}
    mitre_mapping = detail.get("mitre_mapping") or detail.get("mitre") or []
    response_data = detail.get("response") or {}
    response_items = items(response_data)

    summary_ar = (
        detail.get("story", {}).get("summary_ar")
        if isinstance(detail.get("story"), dict)
        else ""
    ) or (
        f"تقرير قضية على الأصل {s(case_obj.get('asset'), 'غير معروف')} "
        f"بدرجة خطر {n(case_obj.get('risk_score'))}. "
        f"عدد الأدلة المرتبطة: {n(case_obj.get('evidence_count') or detail.get('evidence_count'))}."
    )

    recommendations = []
    next_action = s(case_obj.get("next_best_action_ar"))
    if next_action:
        recommendations.append(next_action)
    else:
        recommendations.append("راجع الأدلة المرتبطة بالقضية واتخذ الإجراء حسب سياسة المؤسسة.")

    return _sxdr_apply_entity_contract({
        "ok": True,
        "type": "operations_case_report",
        "case_id": case_id,
        "generated_at": now_iso(),

        "case": case_obj,
        "metrics": {
            "risk_score": n(case_obj.get("risk_score")),
            "readiness_score": n(case_obj.get("readiness_score")),
            "evidence_count": n(case_obj.get("evidence_count") or detail.get("evidence_count")),
            "host_groups": n(case_obj.get("host_groups") or detail.get("host_groups")),
            "network_groups": n(case_obj.get("network_groups") or detail.get("network_groups")),
            "mttd_label": "Demo",
            "mttr_label": "Demo",
        },
        "summary_ar": summary_ar,
        "timeline": timeline,
        "alerts": detail.get("related_alerts") or [],
        "response": response_items,
        "wazuh_context": wazuh_context,
        "suricata_context": suricata_context,
        "mitre_mapping": mitre_mapping,
        "confidence_explanation": _normalize_confidence_explanation(detail.get("confidence_explanation") or []),
        "impact_analysis": detail.get("impact_analysis") or {},
        "recommendations": recommendations,

        "report": detail,
        "data": detail,
    })

@router.get("/operations/reports/asset/{asset}")
def operations_report_asset(asset: str, period: str = Query("7d")) -> Dict[str, Any]:
    asset_name = s(asset)
    requested = normalize_ops_entity({"asset": asset_name})
    if requested.get("is_system_component"):
        raise HTTPException(status_code=404, detail="asset report not available")
    asset_l = asset_name.lower()

    all_alerts = items(alerts_payload(period=period, include_telemetry=False, limit=5000))
    asset_alerts = [
        a for a in all_alerts
        if asset_l in {
            s(a.get("asset") or a.get("target")).lower(),
            s(a.get("asset_display")).lower(),
            s(a.get("internal_ip")).lower(),
            s(a.get("external_observable")).lower(),
        }
    ]

    all_cases = items(cases_payload(period=period, limit=500))
    asset_cases = [
        c for c in all_cases
        if asset_l in {
            s(c.get("asset") or c.get("target")).lower(),
            s(c.get("asset_display")).lower(),
            s(c.get("internal_ip")).lower(),
            s(c.get("external_observable")).lower(),
        }
    ]

    response_data = response_payload(period=period)
    response_items = [
        r for r in items(response_data)
        if s(r.get("asset")).lower() == asset_l
        or s(r.get("case_id")) in {s(c.get("id")) for c in asset_cases}
    ]

    wazuh_groups = [
        a for a in asset_alerts
        if s(a.get("source")).lower() == "wazuh"
        or "wazuh" in [s(x).lower() for x in (a.get("sources") or [])]
    ]

    suricata_groups = [
        a for a in asset_alerts
        if s(a.get("source")).lower() == "suricata"
        or "suricata" in [s(x).lower() for x in (a.get("sources") or [])]
    ]

    highest_severity = max([n(a.get("severity")) for a in asset_alerts] or [0])

    recommendations = []
    if asset_cases:
        recommendations.append("راجع القضايا المرتبطة بهذا الأصل وابدأ بالقضية الأعلى خطورة.")
    if highest_severity >= 7:
        recommendations.append("توجد تنبيهات عالية الخطورة؛ يفضّل جمع أدلة إضافية قبل اتخاذ إجراء.")
    if not recommendations:
        recommendations.append("لا توجد مؤشرات عالية كافية لهذا الأصل ضمن الفترة الحالية.")

    return _sxdr_apply_entity_contract({
        "ok": True,
        "type": "operations_asset_report",
        "asset": asset_name,
        "generated_at": now_iso(),
        "period": period,
        "metrics": {
            "alerts": len(asset_alerts),
            "cases": len(asset_cases),
            "responses": len(response_items),
            "highest_severity": highest_severity,
            "wazuh_groups": len(wazuh_groups),
            "suricata_groups": len(suricata_groups),
        },
        "alerts": sorted(asset_alerts, key=lambda x: s(x.get("last_seen") or x.get("first_seen")), reverse=True)[:100],
        "cases": sorted(asset_cases, key=lambda x: s(x.get("updated_at")), reverse=True)[:50],
        "response": response_items[:50],
        "recommendations": recommendations,
    })

@router.get("/operations/reports/summary")
def operations_report_summary(period: str = Query("7d")) -> Dict[str, Any]:
    snap = _sxdr_apply_entity_contract(snapshot_payload(period=period))
    return {"type": "reports_summary", "generated_at": now_iso(), "snapshot": snap}


@router.get("/operations/overview")
def operations_overview(period: str = Query("7d")) -> Dict[str, Any]:
    data = call(st, "overview", period=period, default=None)
    if isinstance(data, dict):
        return data
    snap = snapshot_payload(period=period)
    return {"type": "operations_overview", "generated_at": now_iso(), "snapshot": snap}


@router.get("/operations/search")
def operations_search(q: str = Query(""), limit: int = Query(100, ge=1, le=1000), period: str = Query("7d")) -> Dict[str, Any]:
    query = q.strip().lower()
    if not query:
        return {"type": "operations_search", "query": q, "items": [], "total": 0, "hint": "empty query skipped"}

    data = call(st, "search", q=q, limit=limit, period=period, default=None)
    if isinstance(data, dict):
        return data

    rows: List[Dict[str, Any]] = []
    for a in items(alerts_payload(period=period, limit=1000)):
        blob = json.dumps(a, ensure_ascii=False, default=str).lower()
        if query in blob:
            rows.append({"type": "alert", "title_ar": a.get("title_ar"), "asset": a.get("asset"), "source": a.get("source"), "severity": a.get("severity"), "count": a.get("count"), "time": a.get("last_seen"), "raw": a})
    for c in items(cases_payload(period=period, limit=300)):
        blob = json.dumps(c, ensure_ascii=False, default=str).lower()
        if query in blob:
            rows.append({"type": "case", "title_ar": c.get("title_ar"), "asset": c.get("asset"), "source": ",".join(c.get("effective_sources") or []), "severity": c.get("risk_score"), "count": c.get("evidence_count"), "time": c.get("updated_at"), "case_id": c.get("id"), "raw": c})

    return {"type": "operations_search", "query": q, "items": rows[:limit], "total": len(rows)}


@router.get("/operations/incidents")
def operations_incidents(period: str = Query("7d")) -> Dict[str, Any]:
    return {"type": "operations_incidents", "items": [], "total": 0, "note": "Incidents are not enabled; cases are the primary investigation object."}


@router.post("/operations/enrollment/command")
def operations_enrollment_command(body: Dict[str, Any] = Body(default_factory=dict), _user=Depends(require_permission("manage_settings", "manage_users"))) -> Dict[str, Any]:
    # Phase 11E-2:
    # Always return a usable enrollment command template, even if the old Wazuh helper is unavailable.
    data = call(st, "enrollment_command", body=body, default=None)

    if isinstance(data, dict):
        old_cmd = data.get("deployment_command") or data.get("command") or ""
        old_status = str(data.get("status") or "")
        if old_cmd and "Use Wazuh agent enrollment command" not in str(old_cmd) and "not-available" not in old_status:
            data.setdefault("ok", True)
            return data

    try:
        from app.operations import standards_engine as _sxdr_std
        std_data = _sxdr_std.enrollment_command(body)
        if isinstance(std_data, dict):
            std_cmd = std_data.get("deployment_command") or std_data.get("command") or ""
            std_status = str(std_data.get("status") or "")
            if std_cmd and "Use Wazuh agent enrollment command" not in str(std_cmd) and "not-available" not in std_status:
                std_data.setdefault("ok", True)
                std_data.setdefault("source", "standards_engine")
                return std_data
    except Exception:
        pass

    import os as _sxdr_os
    import re as _sxdr_re

    raw_name = str(body.get("name") or body.get("agent_name") or "sxdr-agent").strip()
    agent_name = _sxdr_re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_name).strip("-") or "sxdr-agent"
    os_name = str(body.get("os") or "linux").lower().strip()

    manager = (
        _sxdr_os.getenv("WAZUH_MANAGER_HOST")
        or _sxdr_os.getenv("WAZUH_MANAGER")
        or _sxdr_os.getenv("WAZUH_MANAGER_IP")
        or "wazuh.manager"
    )

    linux_cmd = (
        f"sudo WAZUH_MANAGER='{manager}' WAZUH_AGENT_NAME='{agent_name}' "
        f"/var/ossec/bin/agent-auth -m {manager} && "
        f"sudo systemctl restart wazuh-agent"
    )

    windows_cmd = (
        f"msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='{manager}' "
        f"WAZUH_AGENT_NAME='{agent_name}' && NET START WazuhSvc"
    )

    macos_cmd = (
        f"sudo /Library/Ossec/bin/agent-auth -m {manager} -A '{agent_name}' && "
        f"sudo launchctl kickstart -k system/com.wazuh.agent"
    )

    commands = {
        "linux": linux_cmd,
        "windows": windows_cmd,
        "macos": macos_cmd,
    }

    deployment_command = commands.get(os_name, linux_cmd)

    return {
        "ok": True,
        "type": "enrollment_command",
        "agent_name": agent_name,
        "os": os_name,
        "manager": manager,
        "deployment_command": deployment_command,
        "command": deployment_command,
        "commands": commands,
        "status": "command_template_ready",
        "message_ar": "تم توليد أمر ربط جاهز. نفذه على الجهاز المطلوب ثم استخدم فحص الحالة.",
        "note_ar": "إذا لم يكن Wazuh Agent مثبتًا على الجهاز، ثبته أولًا ثم نفذ أمر الربط المناسب.",
        "wazuh_api_create": data if isinstance(data, dict) else {},
    }

@router.get("/operations/enrollment/status")
def operations_enrollment_status(
    agent: str = Query(""),
    name: str = Query(""),
    period: str = Query("7d"),
) -> Dict[str, Any]:
    # Phase 11C:
    # Robust enrollment status.
    # The old path could return found=false for an already registered but disconnected Wazuh agent.
    # This endpoint now checks the operations engine first, then falls back to Wazuh response capabilities.
    target = (agent or name or "").strip()

    data = call(st, "enrollment_status", agent=target, period=period, default=None)
    if isinstance(data, dict) and data.get("found"):
        data.setdefault("ok", True)
        data.setdefault("agent_query", target)
        return data

    caps = call(st, "response_capabilities", default=None)
    items = []
    try:
        items = (((caps or {}).get("agents_status") or {}).get("data") or {}).get("affected_items") or []
    except Exception:
        items = []

    target_l = target.lower()
    matched = None
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        vals = {
            str(item.get("name") or "").lower(),
            str(item.get("id") or "").lower(),
            str(item.get("ip") or "").lower(),
        }
        if target_l and target_l in vals:
            matched = item
            break

    if matched:
        st_text = str(matched.get("status") or "").lower()
        if st_text == "active":
            state = "active"
            msg = "الجهاز مرتبط ومتصل."
        elif st_text:
            state = st_text
            msg = "الجهاز مرتبط في Wazuh لكنه غير متصل حاليًا."
        else:
            state = "registered"
            msg = "الجهاز مرتبط في Wazuh."

        return {
            "ok": True,
            "type": "enrollment_status",
            "agent_query": target,
            "agent": matched,
            "found": True,
            "status": state,
            "message_ar": msg,
            "source": "wazuh_response_capabilities_fallback",
            "period": period,
        }

    if isinstance(data, dict):
        data.setdefault("ok", True)
        data.setdefault("type", "enrollment_status")
        data.setdefault("agent_query", target)
        data.setdefault("found", False)
        data.setdefault("status", "waiting")
        data.setdefault("message_ar", "لم يظهر الجهاز في Wazuh حتى الآن.")
        return data

    return {
        "ok": True,
        "type": "enrollment_status",
        "agent_query": target,
        "found": False,
        "status": "waiting",
        "message_ar": "لم يظهر الجهاز في Wazuh حتى الآن.",
        "period": period,
    }


# Phase 2.3B: API propagation for Case Decision + Response Matrix.
# The operations index already contains rich case/response fields.
# This wrapper makes /operations/cases and /operations/response return them
# instead of the older compact compatibility payload.
try:
    if "_sxdr_phase2_3b_api_wrapped" not in globals():
        _sxdr_phase2_3b_api_wrapped = True

        _sxdr_legacy_cases_payload_phase2_3b = globals().get("cases_payload")
        _sxdr_legacy_fast_cases_payload_phase2_3b = globals().get("fast_cases_payload")
        _sxdr_legacy_case_detail_payload_phase2_3b = globals().get("case_detail_payload")
        _sxdr_legacy_response_payload_phase2_3b = globals().get("response_payload")

        def _sxdr_phase2_3b_read_index():
            try:
                data = call(st, "read_index", default=None)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass

            try:
                data = st.read_index()
                if isinstance(data, dict):
                    return data
            except Exception:
                pass

            try:
                from pathlib import Path
                import json as _json
                p = Path(__file__).resolve().parents[2] / "data" / "operations_standard_index.json"
                if p.exists():
                    data = _json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass

            return {}

        def _sxdr_phase2_3b_cases_from_index(period: str = "7d", limit: int = 100):
            idx = _sxdr_phase2_3b_read_index()
            cases = idx.get("cases") if isinstance(idx, dict) else []
            if not isinstance(cases, list):
                cases = []

            # Preserve all rich fields from index. Only enforce limit.
            out = [c for c in cases if isinstance(c, dict)]
            out = out[: max(1, int(limit or 100))]

            return {
                "type": "operations_cases",
                "period": period,
                "source": "operations_standard_index.phase2_3b",
                "items": out,
                "cases": out,
                "total": len(cases),
                "count": len(out),
                "engine": "case_decision_engine",
            }

        def cases_payload(period: str = "7d", limit: int = 100):
            data = _sxdr_phase2_3b_cases_from_index(period=period, limit=limit)
            if data.get("items"):
                return data

            if callable(_sxdr_legacy_cases_payload_phase2_3b):
                return _sxdr_legacy_cases_payload_phase2_3b(period=period, limit=limit)

            return data

        def fast_cases_payload(period: str = "7d", limit: int = 100):
            data = _sxdr_phase2_3b_cases_from_index(period=period, limit=limit)
            if data.get("items"):
                return data

            if callable(_sxdr_legacy_fast_cases_payload_phase2_3b):
                return _sxdr_legacy_fast_cases_payload_phase2_3b(period=period, limit=limit)

            return data

        def case_detail_payload(case_id: str, period: str = "7d"):
            idx = _sxdr_phase2_3b_read_index()
            cases = idx.get("cases") if isinstance(idx, dict) else []
            groups = idx.get("groups") if isinstance(idx, dict) else []
            responses = idx.get("response") if isinstance(idx, dict) else []

            case = None
            if isinstance(cases, list):
                for c in cases:
                    if not isinstance(c, dict):
                        continue
                    if str(c.get("id") or c.get("case_id")) == str(case_id):
                        case = dict(c)
                        break

            if not case:
                if callable(_sxdr_legacy_case_detail_payload_phase2_3b):
                    return _sxdr_legacy_case_detail_payload_phase2_3b(case_id=case_id, period=period)
                raise HTTPException(status_code=404, detail="case not found")

            group_ids = set(str(x) for x in (case.get("group_ids") or []) if x)
            related_groups = []
            if isinstance(groups, list):
                for g in groups:
                    if not isinstance(g, dict):
                        continue
                    gid = str(g.get("group_id") or g.get("id"))
                    if gid in group_ids:
                        related_groups.append(g)

            related_responses = []
            if isinstance(responses, list):
                for r in responses:
                    if not isinstance(r, dict):
                        continue
                    if str(r.get("case_id")) == str(case_id):
                        related_responses.append(r)

            case["groups"] = related_groups
            case["response_items"] = related_responses

            return {
                "type": "operations_case_detail",
                "period": period,
                "source": "operations_standard_index.phase2_3b",
                "case": case,
                "item": case,
            }

        def response_payload(period: str = "7d", case_id: str = ""):
            idx = _sxdr_phase2_3b_read_index()
            rows = idx.get("response") if isinstance(idx, dict) else []
            if not isinstance(rows, list):
                rows = []

            out = [r for r in rows if isinstance(r, dict)]
            if case_id:
                out = [r for r in out if str(r.get("case_id")) == str(case_id)]
            try:
                state = call(st, "read_state", default={})
                decisions = state.get("decisions") if isinstance(state, dict) and isinstance(state.get("decisions"), dict) else {}
                if decisions:
                    overlaid = []
                    for row in out:
                        did = str(row.get("id") or row.get("decision_id") or "")
                        saved = decisions.get(did) if did else None
                        overlaid.append({**row, **saved} if isinstance(saved, dict) else row)
                    out = overlaid
            except Exception:
                pass

            if out:
                return _sxdr_ops_contract({
                    "type": "operations_response",
                    "period": period,
                    "case_id": case_id,
                    "source": "operations_standard_index.phase2_3b",
                    "items": out,
                    "response": out,
                    "decisions": out,
                    "total": len(out),
                    "engine": "case_decision_engine",
                }, kind="response")

            if callable(_sxdr_legacy_response_payload_phase2_3b):
                return _sxdr_ops_contract(_sxdr_legacy_response_payload_phase2_3b(period=period, case_id=case_id), kind="response")

            return _sxdr_ops_contract({
                "type": "operations_response",
                "period": period,
                "case_id": case_id,
                "items": [],
                "response": [],
                "decisions": [],
                "total": 0,
            }, kind="response")

except Exception as _sxdr_phase2_3b_error:
    try:
        logger.warning("Phase 2.3B API propagation disabled: %s", _sxdr_phase2_3b_error)
    except Exception:
        pass

# Phase 2.5: Watchlist Center API.
# Provides operational visibility and control over assets/IPs/domains/users under monitoring.
try:
    from pathlib import Path as _SXDR_Path
    import json as _sxdr_json
    import hashlib as _sxdr_hashlib
    from datetime import datetime as _sxdr_datetime, timezone as _sxdr_timezone

    _SXDR_DATA_DIR = _SXDR_Path(__file__).resolve().parents[2] / "data"
    _SXDR_WATCHLIST_REGISTRY = _SXDR_DATA_DIR / "governance" / "watchlist_registry.json"
    _SXDR_INDEX_FILE = _SXDR_DATA_DIR / "operations_standard_index.json"

    def _sxdr_now_iso() -> str:
        return _sxdr_datetime.now(_sxdr_timezone.utc).isoformat()

    def _sxdr_read_json_file(path, default):
        try:
            if path.exists():
                return _sxdr_json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
        return default

    def _sxdr_write_json_file(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_sxdr_json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    def _sxdr_watch_registry():
        data = _sxdr_read_json_file(_SXDR_WATCHLIST_REGISTRY, {"type": "watchlist_registry", "items": []})
        if isinstance(data, list):
            data = {"type": "watchlist_registry", "items": data}
        if not isinstance(data, dict):
            data = {"type": "watchlist_registry", "items": []}
        data.setdefault("type", "watchlist_registry")
        data.setdefault("items", [])
        if not isinstance(data.get("items"), list):
            data["items"] = []
        return data

    def _sxdr_save_watch_registry(data):
        _sxdr_write_json_file(_SXDR_WATCHLIST_REGISTRY, data)

    def _sxdr_watch_id(wtype: str, value: str, case_id: str = "") -> str:
        seed = f"{wtype}|{value}|{case_id or 'manual'}"
        return "watch-" + _sxdr_hashlib.sha1(seed.encode()).hexdigest()[:20]

    def _sxdr_read_ops_index():
        data = _sxdr_read_json_file(_SXDR_INDEX_FILE, {})
        return data if isinstance(data, dict) else {}

    def _sxdr_match_watch_item(item, index):
        wtype = str(item.get("type") or "").lower()
        value = str(item.get("value") or "").strip()
        if not value:
            return {"hit_count": 0, "last_seen": "", "evidence": []}

        value_l = value.lower()
        evidence = []
        last_seen = ""

        groups = index.get("groups") if isinstance(index, dict) else []
        if not isinstance(groups, list):
            groups = []

        for g in groups:
            if not isinstance(g, dict):
                continue

            hit = False

            if wtype == "asset":
                hit = value_l == str(g.get("asset") or g.get("target") or "").lower()

            elif wtype == "ip":
                ips = []
                for k in ("src_ips", "dest_ips", "ips", "known_ips"):
                    if isinstance(g.get(k), list):
                        ips += [str(x) for x in g.get(k)]
                    elif g.get(k):
                        ips.append(str(g.get(k)))
                hit = value in ips

            elif wtype == "domain":
                text = " ".join([
                    str(g.get("rule") or ""),
                    str(g.get("original_rule") or ""),
                    str(g.get("title_ar") or ""),
                    str(g.get("explanation_ar") or ""),
                ]).lower()
                hit = value_l in text

            elif wtype == "case":
                hit = value == str(g.get("case_id") or "")

            if hit:
                last_seen = str(g.get("last_seen") or g.get("updated_at") or last_seen)
                evidence.append({
                    "group_id": g.get("group_id") or g.get("id"),
                    "title_ar": g.get("title_ar"),
                    "asset": g.get("asset") or g.get("target"),
                    "risk_score": g.get("risk_score"),
                    "last_seen": g.get("last_seen") or g.get("updated_at"),
                })

        return {
            "hit_count": len(evidence),
            "last_seen": last_seen,
            "evidence": evidence[:20],
        }

    @router.get("/operations/watchlist")
    def operations_watchlist(
        active_only: bool = Query(False),
        type: str = Query(""),
        value: str = Query(""),
        limit: int = Query(500, ge=1, le=5000),
        _user=Depends(require_permission("view_assets")),
    ) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()
        rows = [normalize_ops_entity(x) for x in reg.get("items", []) if isinstance(x, dict)]
        rows = [x for x in rows if not x.get("is_system_component")]

        if active_only:
            rows = [x for x in rows if x.get("active", True)]

        if type:
            rows = [x for x in rows if str(x.get("type") or "").lower() == type.lower()]

        if value:
            q = value.lower()
            rows = [x for x in rows if q in str(x.get("value") or x.get("display_name") or "").lower()]

        rows = [normalize_ops_entity(x) for x in rows]
        rows = [x for x in rows if not x.get("is_system_component")]
        rows.sort(key=lambda x: str(x.get("updated_at") or x.get("created_at") or ""), reverse=True)
        out = rows[:limit]

        return _sxdr_ops_contract({
            "type": "watchlist_registry",
            "source": "governance/watchlist_registry.json",
            "items": out,
            "total": len(rows),
            "count": len(out),
            "active": sum(1 for x in rows if x.get("active", True)),
            "inactive": sum(1 for x in rows if not x.get("active", True)),
        }, kind="watchlist")

    @router.get("/operations/watchlist/summary")
    def operations_watchlist_summary(_user=Depends(require_permission("view_assets"))) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()
        rows = [normalize_ops_entity(x) for x in reg.get("items", []) if isinstance(x, dict)]
        rows = [x for x in rows if not x.get("is_system_component")]

        by_type = {}
        for x in rows:
            t = str(x.get("type") or "unknown")
            by_type[t] = by_type.get(t, 0) + 1

        return {
            "type": "watchlist_summary",
            "total": len(rows),
            "active": sum(1 for x in rows if x.get("active", True)),
            "inactive": sum(1 for x in rows if not x.get("active", True)),
            "by_type": by_type,
            "last_updated": max([str(x.get("updated_at") or x.get("created_at") or "") for x in rows] or [""]),
        }

    @router.post("/operations/watchlist")
    def operations_watchlist_add(body: Dict[str, Any] = Body(default_factory=dict), _user=Depends(require_permission("manage_watchlist"))) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()
        rows = reg.setdefault("items", [])

        wtype = str(body.get("type") or "asset").strip().lower()
        value = str(body.get("value") or body.get("asset") or body.get("ip") or body.get("domain") or "").strip()

        if not value:
            raise HTTPException(status_code=400, detail="watchlist value is required")

        if wtype not in {"asset", "ip", "domain", "user", "case", "rule"}:
            raise HTTPException(status_code=400, detail="unsupported watchlist type")

        case_id = str(body.get("case_id") or "")
        wid = str(body.get("id") or _sxdr_watch_id(wtype, value, case_id))

        existing = None
        for x in rows:
            if isinstance(x, dict) and x.get("id") == wid:
                existing = x
                break

        item = existing or {
            "id": wid,
            "type": wtype,
            "value": value,
            "display_name": body.get("display_name") or value,
            "created_at": _sxdr_now_iso(),
            "hit_count": 0,
        }

        item.update({
            "active": True,
            "source": body.get("source") or "manual",
            "case_id": case_id,
            "risk_score": body.get("risk_score", item.get("risk_score", 0)),
            "risk_level": body.get("risk_level", item.get("risk_level", "")),
            "reason_ar": body.get("reason_ar") or body.get("reason") or item.get("reason_ar") or "إضافة يدوية إلى قائمة المراقبة.",
            "created_by": body.get("created_by") or body.get("actor") or item.get("created_by") or "admin",
            "updated_at": _sxdr_now_iso(),
            "expires_at": body.get("expires_at") or item.get("expires_at") or "",
            "permissions": item.get("permissions") or {
                "can_remove_roles": ["admin", "responder"],
                "can_add_roles": ["admin", "responder"],
            },
        })

        if existing is None:
            rows.append(item)

        _sxdr_save_watch_registry(reg)
        _sxdr_publish_live("watchlist_updated", {"id": wid, "source": "watchlist", "summary": "watchlist item added", "payload": {"id": wid, "type": wtype, "value": value}})

        return {
            "ok": True,
            "action": "add_watchlist",
            "item": item,
            "total": len(rows),
        }

    @router.post("/operations/watchlist/verify-all")
    def operations_watchlist_verify_all(body: Dict[str, Any] = Body(default_factory=dict), _user=Depends(require_permission("manage_watchlist"))) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()
        index = _sxdr_read_ops_index()
        rows = [x for x in reg.get("items", []) if isinstance(x, dict)]

        updated = []
        for item in rows:
            if not item.get("active", True):
                continue

            match = _sxdr_match_watch_item(item, index)
            item["hit_count"] = int(item.get("hit_count") or 0) + int(match.get("hit_count") or 0)
            item["last_seen"] = match.get("last_seen") or item.get("last_seen") or ""
            item["updated_at"] = _sxdr_now_iso()
            item["verification"] = {
                "last_checked_at": _sxdr_now_iso(),
                "result": "matched_recent_events" if match.get("hit_count") else "no_recent_match",
                "evidence_count": match.get("hit_count"),
                "evidence": match.get("evidence", []),
            }
            updated.append(item)

        _sxdr_save_watch_registry(reg)
        _sxdr_publish_live("watchlist_updated", {"source": "watchlist", "summary": "watchlist verified", "payload": {"updated": len(updated)}})

        return {
            "ok": True,
            "action": "verify_all_watchlist",
            "updated": len(updated),
            "items": updated,
        }

    @router.post("/operations/watchlist/{watch_id}/verify")
    def operations_watchlist_verify(watch_id: str, body: Dict[str, Any] = Body(default_factory=dict), _user=Depends(require_permission("manage_watchlist"))) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()
        index = _sxdr_read_ops_index()

        for item in reg.get("items", []):
            if not isinstance(item, dict):
                continue
            if str(item.get("id")) == str(watch_id):
                match = _sxdr_match_watch_item(item, index)
                item["hit_count"] = int(item.get("hit_count") or 0) + int(match.get("hit_count") or 0)
                item["last_seen"] = match.get("last_seen") or item.get("last_seen") or ""
                item["updated_at"] = _sxdr_now_iso()
                item["verification"] = {
                    "last_checked_at": _sxdr_now_iso(),
                    "result": "matched_recent_events" if match.get("hit_count") else "no_recent_match",
                    "evidence_count": match.get("hit_count"),
                    "evidence": match.get("evidence", []),
                }
                _sxdr_save_watch_registry(reg)
                _sxdr_publish_live("watchlist_updated", {"id": str(watch_id), "source": "watchlist", "summary": "watchlist item verified", "payload": {"id": str(watch_id)}})
                return {"ok": True, "item": item}

        raise HTTPException(status_code=404, detail="watchlist item not found")

    @router.post("/operations/watchlist/{watch_id}/remove")
    def operations_watchlist_remove(watch_id: str, body: Dict[str, Any] = Body(default_factory=dict), _user=Depends(require_permission("manage_watchlist"))) -> Dict[str, Any]:
        reg = _sxdr_watch_registry()

        for item in reg.get("items", []):
            if not isinstance(item, dict):
                continue
            if str(item.get("id")) == str(watch_id):
                item["active"] = False
                item["removed_at"] = _sxdr_now_iso()
                item["removed_by"] = body.get("actor") or body.get("removed_by") or "admin"
                item["remove_reason"] = body.get("reason") or body.get("reason_ar") or "إزالة من مركز المراقبة."
                item["updated_at"] = _sxdr_now_iso()
                _sxdr_save_watch_registry(reg)
                _sxdr_publish_live("watchlist_updated", {"id": str(watch_id), "source": "watchlist", "summary": "watchlist item removed", "payload": {"id": str(watch_id)}})
                return {
                    "ok": True,
                    "action": "remove_watchlist",
                    "item": item,
                }

        raise HTTPException(status_code=404, detail="watchlist item not found")

except Exception as _sxdr_watchlist_api_error:
    try:
        logger.warning("Phase 2.5 watchlist center API disabled: %s", _sxdr_watchlist_api_error)
    except Exception:
        pass


# Phase 8B: Safe Autopilot Status API.
try:
    from pathlib import Path as _sxdr_p8_status_Path
    import json as _sxdr_p8_status_json
    from datetime import datetime as _sxdr_p8_status_datetime, timezone as _sxdr_p8_status_timezone

    def _sxdr_p8_status_state_path():
        return _sxdr_p8_status_Path(__file__).resolve().parents[2] / "data" / "autopilot" / "safe_autopilot_state.json"

    @router.get("/operations/autopilot/status")
    def operations_autopilot_status() -> Dict[str, Any]:
        p = _sxdr_p8_status_state_path()
        data: Dict[str, Any] = {"type": "safe_autopilot_status", "enabled": True, "executed": {}, "blocked": {}, "last_run": {}}
        try:
            if p.exists():
                loaded = _sxdr_p8_status_json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data.update(loaded)
        except Exception as e:
            data["error"] = str(e)
        data["path"] = str(p)
        data["checked_at"] = _sxdr_p8_status_datetime.now(_sxdr_p8_status_timezone.utc).isoformat()
        data["executed_count"] = len(data.get("executed") or {})
        data["blocked_count"] = len(data.get("blocked") or {})
        data["policy_ar"] = "ينفذ تلقائيًا الإجراءات الآمنة فقط للقضايا عالية الخطر والثقة. لا ينفذ الإجراءات المحمية أو الخطيرة."
        return data
except Exception as _sxdr_p8_status_error:
    try:
        logger.warning("Phase 8B autopilot status API disabled: %s", _sxdr_p8_status_error)
    except Exception:
        pass

# Phase 8D-A: Active Response Governance for endpoint isolation readiness.
# This does NOT auto-isolate. It exposes readiness and guarded execution semantics.
try:
    import os as _sxdr_ar_os
    import json as _sxdr_ar_json
    import time as _sxdr_ar_time
    from pathlib import Path as _sxdr_ar_Path
    from datetime import datetime as _sxdr_ar_datetime, timezone as _sxdr_ar_timezone
    from fastapi import Body as _sxdr_ar_Body

    _SXDR_PROTECTED_AGENTS = {"my-computer", "localhost", "wping"}

    def _sxdr_ar_now():
        return _sxdr_ar_datetime.now(_sxdr_ar_timezone.utc).isoformat()

    def _sxdr_ar_s(v, default=""):
        if v is None:
            return default
        try:
            text = str(v)
            return text if text else default
        except Exception:
            return default

    def _sxdr_ar_data_dir():
        p = _sxdr_ar_Path("/app/data/active_response")
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _sxdr_ar_audit_path():
        return _sxdr_ar_data_dir() / "active_response_audit.jsonl"

    def _sxdr_ar_write_audit(item):
        item = dict(item or {})
        item.setdefault("created_at", _sxdr_ar_now())
        with _sxdr_ar_audit_path().open("a", encoding="utf-8") as f:
            f.write(_sxdr_ar_json.dumps(item, ensure_ascii=False, default=str) + "\n")

    def _sxdr_ar_env_bool(name, default=False):
        value = _sxdr_ar_os.environ.get(name)
        if value is None:
            return default
        return str(value).strip().lower() in {"1", "true", "yes", "on"}

    def _sxdr_ar_protected_agents():
        extra = _sxdr_ar_os.environ.get("SXDR_PROTECTED_AGENTS", "")
        out = set(_SXDR_PROTECTED_AGENTS)
        for x in extra.split(","):
            x = x.strip()
            if x:
                out.add(x)
        return out

    def _sxdr_ar_capability_config():
        return {
            "endpoint_isolation_enabled": _sxdr_ar_env_bool("SXDR_ENABLE_ENDPOINT_ISOLATION", False),
            "isolate_command": _sxdr_ar_os.environ.get("SXDR_WAZUH_ISOLATE_COMMAND", "!sxdr-isolate"),
            "unisolate_command": _sxdr_ar_os.environ.get("SXDR_WAZUH_UNISOLATE_COMMAND", "!sxdr-unisolate"),
            "protected_agents": sorted(_sxdr_ar_protected_agents()),
        }

    def _sxdr_ar_agents_from_capabilities():
        # Reuse existing Wazuh capability function if available through stabilizer call.
        data = None
        try:
            data = call(st, "response_capabilities", default=None)
        except Exception:
            data = None

        if not isinstance(data, dict):
            try:
                data = response_capabilities()
            except Exception:
                data = {}

        items = (
            (((data or {}).get("agents_status") or {}).get("data") or {}).get("affected_items")
            or []
        )
        return items if isinstance(items, list) else []

    def _sxdr_ar_find_agent(asset):
        asset_l = _sxdr_ar_s(asset).lower()
        for ag in _sxdr_ar_agents_from_capabilities():
            if not isinstance(ag, dict):
                continue
            name = _sxdr_ar_s(ag.get("name"))
            aid = _sxdr_ar_s(ag.get("id"))
            ip = _sxdr_ar_s(ag.get("ip"))
            if asset_l and asset_l in {name.lower(), aid.lower(), ip.lower()}:
                return ag
        return None

    def _sxdr_ar_readiness(asset):
        cfg = _sxdr_ar_capability_config()
        ag = _sxdr_ar_find_agent(asset)
        asset_name = _sxdr_ar_s(asset)

        reasons = []
        if not ag:
            reasons.append("agent_not_found")
            return {
                "type": "endpoint_isolation_readiness",
                "ready": False,
                "asset": asset_name,
                "reason": "agent_not_found",
                "reasons": reasons,
                "config": cfg,
                "message_ar": "تعذر العثور على وكيل Wazuh مرتبط بهذا الأصل.",
            }

        agent_name = _sxdr_ar_s(ag.get("name"))
        agent_id = _sxdr_ar_s(ag.get("id"))
        status = _sxdr_ar_s(ag.get("status")).lower()
        protected = agent_name in _sxdr_ar_protected_agents() or asset_name in _sxdr_ar_protected_agents()

        if status != "active":
            reasons.append("agent_not_active")
        if protected:
            reasons.append("protected_agent")
        if not cfg["endpoint_isolation_enabled"]:
            reasons.append("endpoint_isolation_disabled")
        if not cfg["isolate_command"]:
            reasons.append("isolate_command_not_configured")

        ready = not reasons

        if protected:
            msg = "هذا الأصل محمي ولا يسمح النظام بعزله من الواجهة."
        elif status != "active":
            msg = "وكيل Wazuh غير نشط، لا يمكن تنفيذ العزل."
        elif not cfg["endpoint_isolation_enabled"]:
            msg = "العزل غير مفعّل بعد. فعّل SXDR_ENABLE_ENDPOINT_ISOLATION=1 بعد اختبار أمر Wazuh Active Response."
        elif not cfg["isolate_command"]:
            msg = "أمر العزل غير معرف في إعدادات Wazuh Active Response."
        else:
            msg = "العزل جاهز للتنفيذ بعد الاعتماد والتأكيد الكتابي."

        return {
            "type": "endpoint_isolation_readiness",
            "ready": ready,
            "asset": asset_name,
            "agent": {
                "id": agent_id,
                "name": agent_name,
                "ip": ag.get("ip"),
                "status": ag.get("status"),
                "lastKeepAlive": ag.get("lastKeepAlive"),
            },
            "protected": protected,
            "requires_approval": True,
            "requires_confirmation": True,
            "confirmation_phrase": "ISOLATE",
            "reason": reasons[0] if reasons else "ready",
            "reasons": reasons,
            "config": cfg,
            "message_ar": msg,
        }

    def _sxdr_ar_wazuh_active_response(agent_id, command, arguments=None):
        # Uses existing Wazuh API configuration indirectly through response_governance_routes if available.
        # This endpoint is intentionally conservative: if no direct helper is available, record not_configured.
        try:
            from app.api.response_governance_routes import _wazuh_api_request
            payload = {
                "command": command,
                "arguments": arguments or [],
            }
            return _wazuh_api_request(
                method="PUT",
                path=f"/active-response?agents_list={agent_id}",
                json=payload,
            )
        except Exception as e:
            return {
                "ok": False,
                "error": str(e),
                "mode": "wazuh-active-response",
                "message_ar": "تعذر استخدام مساعد Wazuh Active Response الحالي من داخل operations.",
            }

    @router.get("/operations/active-response/isolation/readiness")
    def operations_isolation_readiness(asset: str = Query(""), _user=Depends(require_permission("view_response"))) -> Dict[str, Any]:
        return _sxdr_ar_readiness(asset)

    @router.get("/operations/active-response/audit")
    def operations_active_response_audit(limit: int = Query(100, ge=1, le=500), _user=Depends(require_permission("view_response"))) -> Dict[str, Any]:
        path = _sxdr_ar_audit_path()
        rows = []
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
                try:
                    rows.append(_sxdr_ar_json.loads(line))
                except Exception:
                    pass
        return {"type": "active_response_audit", "items": rows, "total": len(rows)}

    @router.post("/operations/active-response/isolate")
    def operations_isolate_endpoint(body: Dict[str, Any] = _sxdr_ar_Body(default_factory=dict), user=Depends(require_permission("execute_response"))) -> Dict[str, Any]:
        asset = _sxdr_ar_s(body.get("asset"))
        case_id = _sxdr_ar_s(body.get("case_id"))
        decision_id = _sxdr_ar_s(body.get("decision_id"))
        actor = actor_from_user(user)
        approved = bool(body.get("approved"))
        confirmation = _sxdr_ar_s(body.get("confirmation"))

        readiness = _sxdr_ar_readiness(asset)

        proof = {
            "executor_version": "sxdr.active_response_governance.v1",
            "executed_at": _sxdr_ar_now(),
            "action": "isolate_endpoint",
            "asset": asset,
            "case_id": case_id,
            "decision_id": decision_id,
            "actor": actor,
            "readiness": readiness,
            "confirmation_required": "ISOLATE",
            "approved": approved,
        }

        if not approved or confirmation != "ISOLATE":
            result = {
                "ok": False,
                "status": "approval_required",
                "action": "isolate_endpoint",
                "message_ar": "لم يتم تنفيذ العزل. يتطلب اعتمادًا وتأكيدًا كتابيًا بالقيمة ISOLATE.",
                "proof": proof,
            }
            _sxdr_ar_write_audit(result)
            return result

        if not readiness.get("ready"):
            result = {
                "ok": False,
                "status": "not_executed",
                "action": "isolate_endpoint",
                "reason": readiness.get("reason"),
                "message_ar": readiness.get("message_ar"),
                "proof": proof,
            }
            _sxdr_ar_write_audit(result)
            return result

        cfg = readiness.get("config") or {}
        agent_id = ((readiness.get("agent") or {}).get("id") or "")
        command = cfg.get("isolate_command") or "!sxdr-isolate"

        wazuh_result = _sxdr_ar_wazuh_active_response(
            agent_id=agent_id,
            command=command,
            arguments=[asset, case_id, decision_id],
        )

        ok = bool(wazuh_result.get("ok") or wazuh_result.get("error") == 0)
        proof["wazuh_active_response"] = wazuh_result
        proof["agent_id"] = agent_id
        proof["command"] = command

        result = {
            "ok": ok,
            "status": "executed" if ok else "failed",
            "action": "isolate_endpoint",
            "rollback_supported": True if ok else False,
            "rollback_action": "unisolate_endpoint" if ok else "",
            "message_ar": "تم إرسال أمر العزل إلى Wazuh Active Response." if ok else "فشل إرسال أمر العزل إلى Wazuh Active Response.",
            "proof": proof,
        }
        _sxdr_ar_write_audit(result)
        return result

    @router.post("/operations/active-response/unisolate")
    def operations_unisolate_endpoint(body: Dict[str, Any] = _sxdr_ar_Body(default_factory=dict), user=Depends(require_permission("execute_response"))) -> Dict[str, Any]:
        asset = _sxdr_ar_s(body.get("asset"))
        case_id = _sxdr_ar_s(body.get("case_id"))
        decision_id = _sxdr_ar_s(body.get("decision_id"))
        actor = actor_from_user(user)
        approved = bool(body.get("approved"))
        confirmation = _sxdr_ar_s(body.get("confirmation"))

        readiness = _sxdr_ar_readiness(asset)
        cfg = readiness.get("config") or {}

        proof = {
            "executor_version": "sxdr.active_response_governance.v1",
            "executed_at": _sxdr_ar_now(),
            "action": "unisolate_endpoint",
            "asset": asset,
            "case_id": case_id,
            "decision_id": decision_id,
            "actor": actor,
            "readiness": readiness,
            "confirmation_required": "UNISOLATE",
            "approved": approved,
        }

        if not approved or confirmation != "UNISOLATE":
            result = {
                "ok": False,
                "status": "approval_required",
                "action": "unisolate_endpoint",
                "message_ar": "لم يتم فك العزل. يتطلب اعتمادًا وتأكيدًا كتابيًا بالقيمة UNISOLATE.",
                "proof": proof,
            }
            _sxdr_ar_write_audit(result)
            return result

        if not cfg.get("endpoint_isolation_enabled"):
            result = {
                "ok": False,
                "status": "not_executed",
                "action": "unisolate_endpoint",
                "reason": "endpoint_isolation_disabled",
                "message_ar": "فك العزل غير مفعّل بعد لأن أوامر العزل لم يتم اختبارها.",
                "proof": proof,
            }
            _sxdr_ar_write_audit(result)
            return result

        agent = readiness.get("agent") or {}
        agent_id = agent.get("id") or ""
        command = cfg.get("unisolate_command") or "!sxdr-unisolate"

        if not agent_id:
            result = {
                "ok": False,
                "status": "not_executed",
                "action": "unisolate_endpoint",
                "reason": "agent_not_found",
                "message_ar": "تعذر تحديد وكيل Wazuh لفك العزل.",
                "proof": proof,
            }
            _sxdr_ar_write_audit(result)
            return result

        wazuh_result = _sxdr_ar_wazuh_active_response(
            agent_id=agent_id,
            command=command,
            arguments=[asset, case_id, decision_id],
        )

        ok = bool(wazuh_result.get("ok") or wazuh_result.get("error") == 0)
        proof["wazuh_active_response"] = wazuh_result
        proof["agent_id"] = agent_id
        proof["command"] = command

        result = {
            "ok": ok,
            "status": "executed" if ok else "failed",
            "action": "unisolate_endpoint",
            "message_ar": "تم إرسال أمر فك العزل إلى Wazuh Active Response." if ok else "فشل إرسال أمر فك العزل إلى Wazuh Active Response.",
            "proof": proof,
        }
        _sxdr_ar_write_audit(result)
        return result

except Exception as _sxdr_ar_error:
    try:
        logger.warning("Phase 8D-A active response governance routes disabled: %s", _sxdr_ar_error)
    except Exception:
        pass

# Phase 8E: Active block_ip governance endpoints.
# block_ip is intentionally active through Wazuh Active Response firewall-drop when an IP and active agent are available.
# isolate_endpoint remains governed by Phase 8D readiness and explicit confirmation.
try:
    import ipaddress as _sxdr_block_ipaddress
    import json as _sxdr_block_json
    from pathlib import Path as _sxdr_block_Path
    from datetime import datetime as _sxdr_block_datetime, timezone as _sxdr_block_timezone
    from fastapi import Body as _sxdr_block_Body

    def _sxdr_block_now():
        return _sxdr_block_datetime.now(_sxdr_block_timezone.utc).isoformat()

    def _sxdr_block_s(v, default=""):
        if v is None:
            return default
        try:
            text = str(v)
            return text if text else default
        except Exception:
            return default

    def _sxdr_block_data_dir():
        p = _sxdr_block_Path("/app/data/active_response")
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _sxdr_block_audit_path():
        return _sxdr_block_data_dir() / "active_response_audit.jsonl"

    def _sxdr_block_registry_path():
        return _sxdr_block_data_dir() / "blocked_ips_registry.json"

    def _sxdr_block_write_audit(item):
        item = dict(item or {})
        item.setdefault("created_at", _sxdr_block_now())
        try:
            # Reuse Phase 8D audit if loaded.
            if callable(globals().get("_sxdr_ar_write_audit")):
                globals()["_sxdr_ar_write_audit"](item)
                return
        except Exception:
            pass
        with _sxdr_block_audit_path().open("a", encoding="utf-8") as f:
            f.write(_sxdr_block_json.dumps(item, ensure_ascii=False, default=str) + "\n")

    def _sxdr_block_load_registry():
        p = _sxdr_block_registry_path()
        if not p.exists():
            return {"type": "blocked_ips_registry", "items": []}
        try:
            data = _sxdr_block_json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"type": "blocked_ips_registry", "items": []}
        except Exception:
            return {"type": "blocked_ips_registry", "items": []}

    def _sxdr_block_save_registry(data):
        p = _sxdr_block_registry_path()
        p.write_text(_sxdr_block_json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    def _sxdr_block_valid_ip(ip):
        try:
            obj = _sxdr_block_ipaddress.ip_address(_sxdr_block_s(ip).strip())
            return True, str(obj), ""
        except Exception as e:
            return False, _sxdr_block_s(ip), str(e)

    def _sxdr_block_agents():
        try:
            if callable(globals().get("_sxdr_ar_agents_from_capabilities")):
                return globals()["_sxdr_ar_agents_from_capabilities"]()
        except Exception:
            pass
        data = None
        try:
            data = call(st, "response_capabilities", default=None)
        except Exception:
            data = None
        items = ((((data or {}).get("agents_status") or {}).get("data") or {}).get("affected_items") or [])
        return items if isinstance(items, list) else []

    def _sxdr_block_pick_agent(asset=""):
        asset_l = _sxdr_block_s(asset).strip().lower()
        candidates = []
        for ag in _sxdr_block_agents():
            if not isinstance(ag, dict):
                continue
            aid = _sxdr_block_s(ag.get("id"))
            name = _sxdr_block_s(ag.get("name"))
            ip = _sxdr_block_s(ag.get("ip"))
            status = _sxdr_block_s(ag.get("status")).lower()
            if aid == "000":
                continue
            if status == "active":
                candidates.append(ag)
            if asset_l and asset_l in {aid.lower(), name.lower(), ip.lower()}:
                return ag
        return candidates[0] if candidates else None

    def _sxdr_block_readiness(ip: str, asset: str = ""):
        ok_ip, canonical_ip, ip_error = _sxdr_block_valid_ip(ip)
        ag = _sxdr_block_pick_agent(asset)
        reasons = []
        if not ok_ip:
            reasons.append("invalid_ip")
        if not ag:
            reasons.append("active_agent_not_found")
        elif _sxdr_block_s(ag.get("status")).lower() != "active":
            reasons.append("agent_not_active")

        ready = not reasons
        if not ok_ip:
            msg = "عنوان IP غير صالح للحظر."
        elif not ag:
            msg = "لا يوجد وكيل Wazuh نشط لتنفيذ حظر IP."
        elif _sxdr_block_s(ag.get("status")).lower() != "active":
            msg = "وكيل Wazuh المحدد غير نشط."
        else:
            msg = "حظر IP جاهز للتنفيذ بعد الاعتماد والتأكيد الكتابي."

        return {
            "type": "block_ip_readiness",
            "ready": ready,
            "ip": canonical_ip,
            "asset": _sxdr_block_s(asset),
            "agent": {
                "id": _sxdr_block_s((ag or {}).get("id")),
                "name": _sxdr_block_s((ag or {}).get("name")),
                "ip": (ag or {}).get("ip"),
                "status": (ag or {}).get("status"),
                "lastKeepAlive": (ag or {}).get("lastKeepAlive"),
            } if ag else {},
            "requires_approval": True,
            "requires_confirmation": True,
            "confirmation_phrase": "BLOCK",
            "reason": reasons[0] if reasons else "ready",
            "reasons": reasons,
            "message_ar": msg,
            "mode": "wazuh-active-response/firewall-drop",
        }

    def _sxdr_block_run_firewall_drop(ip, asset="", case_id="", decision_id=""):
        decision = {
            "id": decision_id or f"manual-block-{ip}",
            "decision_id": decision_id,
            "case_id": case_id,
            "asset": asset,
            "target_type": "ip",
            "target_value": ip,
            "action": "block_ip",
        }
        try:
            from app.api.response_governance_routes import _run_wazuh_firewall_drop
            return _run_wazuh_firewall_drop(decision, ip)
        except Exception as e:
            return {
                "ok": False,
                "mode": "wazuh-active-response/firewall-drop",
                "error": str(e),
                "message_ar": "تعذر تشغيل Wazuh firewall-drop من مسار الحوكمة الحالي.",
            }

    def _sxdr_block_registry_upsert(ip, item):
        data = _sxdr_block_load_registry()
        rows = data.setdefault("items", [])
        found = False
        for i, row in enumerate(rows):
            if _sxdr_block_s(row.get("ip")) == ip:
                rows[i] = {**row, **item, "ip": ip, "updated_at": _sxdr_block_now()}
                found = True
                break
        if not found:
            rows.append({**item, "ip": ip, "created_at": _sxdr_block_now(), "updated_at": _sxdr_block_now()})
        _sxdr_block_save_registry(data)
        return data

    @router.get("/operations/active-response/block-ip/readiness")
    def operations_block_ip_readiness(ip: str = Query(""), asset: str = Query(""), _user=Depends(require_permission("view_response"))) -> Dict[str, Any]:
        return _sxdr_block_readiness(ip=ip, asset=asset)

    @router.get("/operations/active-response/block-ip/registry")
    def operations_block_ip_registry(_user=Depends(require_permission("view_response"))) -> Dict[str, Any]:
        return _sxdr_block_load_registry()

    @router.post("/operations/active-response/block-ip")
    def operations_block_ip(body: Dict[str, Any] = _sxdr_block_Body(default_factory=dict), user=Depends(require_permission("execute_response"))) -> Dict[str, Any]:
        ip_raw = _sxdr_block_s(body.get("ip") or body.get("target_value"))
        asset = _sxdr_block_s(body.get("asset"))
        case_id = _sxdr_block_s(body.get("case_id"))
        decision_id = _sxdr_block_s(body.get("decision_id"))
        actor = actor_from_user(user)
        approved = bool(body.get("approved"))
        confirmation = _sxdr_block_s(body.get("confirmation"))
        readiness = _sxdr_block_readiness(ip=ip_raw, asset=asset)
        ip = readiness.get("ip") or ip_raw

        proof = {
            "executor_version": "sxdr.active_response_governance.v2",
            "executed_at": _sxdr_block_now(),
            "action": "block_ip",
            "ip": ip,
            "asset": asset,
            "case_id": case_id,
            "decision_id": decision_id,
            "actor": actor,
            "readiness": readiness,
            "confirmation_required": "BLOCK",
            "approved": approved,
        }

        if not approved or confirmation != "BLOCK":
            result = {
                "ok": False,
                "status": "approval_required",
                "action": "block_ip",
                "message_ar": "لم يتم تنفيذ الحظر. يتطلب اعتمادًا وتأكيدًا كتابيًا بالقيمة BLOCK.",
                "rollback_supported": False,
                "proof": proof,
            }
            _sxdr_block_write_audit(result)
            return result

        if not readiness.get("ready"):
            result = {
                "ok": False,
                "status": "not_executed",
                "action": "block_ip",
                "reason": readiness.get("reason"),
                "message_ar": readiness.get("message_ar"),
                "rollback_supported": False,
                "proof": proof,
            }
            _sxdr_block_write_audit(result)
            return result

        run = _sxdr_block_run_firewall_drop(ip=ip, asset=asset, case_id=case_id, decision_id=decision_id)
        ok = bool(run.get("ok") or run.get("error") == 0)
        proof["wazuh_active_response"] = run
        proof["mode"] = "wazuh-active-response/firewall-drop"

        result = {
            "ok": ok,
            "status": "executed" if ok else "failed",
            "action": "block_ip",
            "ip": ip,
            "message_ar": f"تم إرسال أمر حظر IP {ip} عبر Wazuh Active Response." if ok else "فشل إرسال أمر حظر IP عبر Wazuh Active Response.",
            "rollback_supported": True if ok else False,
            "rollback_action": "unblock_ip" if ok else "",
            "proof": proof,
        }
        _sxdr_block_write_audit(result)
        _sxdr_block_registry_upsert(ip, {
            "active": bool(ok),
            "asset": asset,
            "case_id": case_id,
            "decision_id": decision_id,
            "actor": actor,
            "status": result["status"],
            "message_ar": result["message_ar"],
            "last_result": result,
        })
        return result

    @router.post("/operations/active-response/unblock-ip")
    def operations_unblock_ip(body: Dict[str, Any] = _sxdr_block_Body(default_factory=dict), user=Depends(require_permission("execute_response"))) -> Dict[str, Any]:
        ip_raw = _sxdr_block_s(body.get("ip") or body.get("target_value"))
        ok_ip, ip, ip_error = _sxdr_block_valid_ip(ip_raw)
        actor = actor_from_user(user)
        case_id = _sxdr_block_s(body.get("case_id"))
        decision_id = _sxdr_block_s(body.get("decision_id"))
        approved = bool(body.get("approved"))
        confirmation = _sxdr_block_s(body.get("confirmation"))
        proof = {
            "executor_version": "sxdr.active_response_governance.v2",
            "executed_at": _sxdr_block_now(),
            "action": "unblock_ip",
            "ip": ip,
            "case_id": case_id,
            "decision_id": decision_id,
            "actor": actor,
            "approved": approved,
            "confirmation_required": "UNBLOCK",
        }
        if not ok_ip:
            result = {"ok": False, "status": "not_executed", "action": "unblock_ip", "reason": "invalid_ip", "message_ar": "عنوان IP غير صالح.", "proof": proof}
            _sxdr_block_write_audit(result)
            return result
        if not approved or confirmation != "UNBLOCK":
            result = {"ok": False, "status": "approval_required", "action": "unblock_ip", "message_ar": "لم يتم فك الحظر. يتطلب اعتمادًا وتأكيدًا كتابيًا بالقيمة UNBLOCK.", "proof": proof}
            _sxdr_block_write_audit(result)
            return result

        # Wazuh firewall-drop rollback differs by platform. Record governed unblock unless an explicit unblock command is configured later.
        result = {
            "ok": True,
            "status": "recorded",
            "action": "unblock_ip",
            "ip": ip,
            "message_ar": "تم تسجيل طلب فك الحظر محليًا. فعّل أمر Wazuh مخصص لفك الحظر إذا كانت بيئتك تتطلب إزالة فعلية من جدار النار.",
            "proof": proof,
        }
        _sxdr_block_write_audit(result)
        _sxdr_block_registry_upsert(ip, {"active": False, "status": "unblock_recorded", "actor": actor, "case_id": case_id, "decision_id": decision_id, "last_result": result})
        return result

except Exception as _sxdr_block_error:
    try:
        logger.warning("Phase 8E block_ip active response routes disabled: %s", _sxdr_block_error)
    except Exception:
        pass

# Phase 10: expose operations index refresh state.
try:
    @router.get("/operations/index-refresh-state")
    def operations_index_refresh_state() -> Dict[str, Any]:
        data = call(st, "operations_index_refresh_state", default=None)
        if isinstance(data, dict):
            return data
        return {"type": "operations_index_refresh_state", "mode": "unknown", "dirty": False}
except Exception as _sxdr_phase10_route_error:
    try:
        logger.warning("Phase 10 refresh-state route disabled: %s", _sxdr_phase10_route_error)
    except Exception:
        pass


# ======================= SXDR PHASE20A CORE LOGIC PATCH =======================
def _sxdr20_s(v):
    try:
        return "" if v is None else str(v)
    except Exception:
        return ""

def _sxdr20_l(v):
    return _sxdr20_s(v).lower()

def _sxdr20_i(v, d=0):
    try:
        return int(v)
    except Exception:
        return d

def _sxdr20_text(row):
    if not isinstance(row, dict):
        return ""
    keys = ("title", "title_ar", "description", "rule", "signature", "message", "raw", "classification", "category")
    return " ".join(_sxdr20_s(row.get(k)) for k in keys).lower()

def _sxdr20_is_sca(row):
    txt = _sxdr20_text(row)
    return ("cis microsoft windows" in txt or "benchmark v" in txt or "sca summary" in txt or "windows security baseline" in txt)

def _sxdr20_bucket(row):
    txt = _sxdr20_text(row)
    if "sca summary" in txt or "score less than" in txt:
        return "windows_baseline", "مراجعة معيار أمان Windows"
    if "password" in txt or "account lockout" in txt or "accounts:" in txt or "user account control" in txt:
        return "account_policy", "سياسات الحسابات وكلمات المرور"
    if "audit " in txt or "logon" in txt or "object access" in txt or "credential validation" in txt:
        return "audit_policy", "سياسات التدقيق والسجلات"
    if "firewall" in txt or "ipsec" in txt:
        return "firewall_policy", "سياسات الجدار الناري"
    if "service" in txt or "spooler" in txt or "remote desktop" in txt or "xbox" in txt or "bluetooth" in txt or "winrm" in txt:
        return "service_hardening", "تقوية الخدمات"
    if "network" in txt or "dns" in txt or "icmp" in txt or "ipv6" in txt or "ntlm" in txt or "kerberos" in txt:
        return "network_policy", "سياسات الشبكة"
    if "defender" in txt or "attack surface" in txt or "scan removable" in txt or "antivirus" in txt:
        return "endpoint_protection", "حماية نقطة النهاية"
    return "system_hardening", "تقوية إعدادات النظام"

def _sxdr20_detection_source(row):
    if not isinstance(row, dict):
        return "unknown"
    src = _sxdr20_l(row.get("source") or row.get("collector_source") or "")
    txt = " ".join([
        _sxdr20_l(row.get("source")), _sxdr20_l(row.get("collector_source")),
        _sxdr20_l(row.get("detection_source")), _sxdr20_l(row.get("signature")),
        _sxdr20_l(row.get("signature_id")), _sxdr20_l(row.get("flow_id")),
        _sxdr20_l(row.get("proto")), _sxdr20_l(row.get("event_type")),
        _sxdr20_l(row.get("title")), _sxdr20_l(row.get("title_ar")), _sxdr20_l(row.get("raw")),
    ])
    if _sxdr20_is_sca(row):
        return "wazuh"
    if src == "suricata" or row.get("signature_id") or row.get("flow_id") or row.get("proto"):
        return "suricata"
    if "suricata" in txt and ("signature" in txt or "eve" in txt or "flow" in txt or "icmp" in txt or "http" in txt):
        return "suricata"
    return src or "unknown"

def _sxdr20_row(row):
    if not isinstance(row, dict):
        return row
    out = dict(row)
    out["collector_source"] = _sxdr20_s(out.get("collector_source") or out.get("source") or "unknown").lower()
    out["detection_source"] = _sxdr20_detection_source(out)
    out["evidence_source"] = out["detection_source"]

    if _sxdr20_is_sca(out):
        b, title = _sxdr20_bucket(out)
        out.update({
            "classification": "compliance_baseline",
            "case_type": out.get("case_type") or "endpoint_baseline",
            "sca_bucket": b,
            "title_ar": title,
            "title": out.get("title") or title,
            "noise_category": "baseline",
            "risk_score": min(_sxdr20_i(out.get("risk_score"), 55), 55),
            "signal_strength": min(_sxdr20_i(out.get("signal_strength"), 45), 45),
            "severity": min(_sxdr20_i(out.get("severity"), 5), 5),
            "noise_score": max(_sxdr20_i(out.get("noise_score"), 0), 60),
        })

    risk = _sxdr20_i(out.get("risk_score"), 0)
    sev = _sxdr20_i(out.get("severity"), 0)
    if risk >= 90 or sev >= 12:
        out["risk_band"], out["severity_label_ar"] = "critical", "حرج"
    elif risk >= 75 or sev >= 10:
        out["risk_band"], out["severity_label_ar"] = "high", "عالٍ"
    elif risk >= 50 or sev >= 7:
        out["risk_band"], out["severity_label_ar"] = "medium", "متوسط"
    else:
        out["risk_band"], out["severity_label_ar"] = "low", "منخفض"
    return out

def _sxdr20_count(row):
    return max(1, _sxdr20_i(row.get("count") or row.get("event_count") or row.get("events_count") or 1, 1))

def _sxdr20_samples(row):
    for k in ("samples", "events"):
        v = row.get(k)
        if isinstance(v, list):
            return [x for x in v if isinstance(x, dict)]
    return []

def _sxdr20_rollup(rows, limit=None):
    if not isinstance(rows, list):
        return rows
    normal, sca = [], {}
    for raw in rows:
        if not isinstance(raw, dict):
            continue
        row = _sxdr20_row(raw)
        if _sxdr20_is_sca(row):
            bucket, title = _sxdr20_bucket(row)
            asset = _sxdr20_s(row.get("asset") or row.get("agent") or row.get("hostname") or "unknown")
            key = f"{asset}|wazuh|sca|{bucket}"
            cur = sca.get(key)
            if not cur:
                cur = dict(row)
                cur.update({
                    "id": row.get("id") or row.get("group_id") or key,
                    "group_id": row.get("group_id") or row.get("id") or key,
                    "aggregation_key": key,
                    "title_ar": title,
                    "title": title,
                    "classification": "compliance_baseline",
                    "case_type": "endpoint_baseline",
                    "count": 0,
                    "event_count": 0,
                    "samples": [],
                    "rolled_up": True,
                    "rolled_up_count": 0,
                    "source": row.get("source") or "wazuh",
                    "collector_source": row.get("collector_source") or "wazuh",
                    "detection_source": "wazuh",
                    "risk_score": min(_sxdr20_i(row.get("risk_score"), 55), 55),
                    "signal_strength": min(_sxdr20_i(row.get("signal_strength"), 45), 45),
                    "severity": min(_sxdr20_i(row.get("severity"), 5), 5),
                })
                sca[key] = cur
            c = _sxdr20_count(row)
            cur["count"] = _sxdr20_i(cur.get("count"), 0) + c
            cur["event_count"] = _sxdr20_i(cur.get("event_count"), 0) + c
            cur["rolled_up_count"] = _sxdr20_i(cur.get("rolled_up_count"), 0) + 1
            for sm in _sxdr20_samples(row)[:2]:
                if len(cur["samples"]) < 8:
                    cur["samples"].append(_sxdr20_row(sm))
            for k in ("last_seen", "updated_at", "time", "timestamp"):
                ts = row.get(k)
                if ts and _sxdr20_s(ts) > _sxdr20_s(cur.get(k)):
                    cur[k] = ts
        else:
            normal.append(row)

    merged = list(sca.values()) + normal
    merged.sort(key=lambda x: (_sxdr20_s(x.get("last_seen") or x.get("updated_at") or x.get("time") or x.get("timestamp")), _sxdr20_i(x.get("risk_score"), 0), _sxdr20_count(x)), reverse=True)
    return merged[:int(limit)] if limit else merged

def _sxdr20_alert_payload(payload):
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    for key in ("items", "groups", "alerts"):
        if isinstance(out.get(key), list):
            out[key] = _sxdr20_rollup(out[key])
    rows = out.get("items") if isinstance(out.get("items"), list) else out.get("groups") if isinstance(out.get("groups"), list) else []
    summary = dict(out.get("summary") or {})
    summary.update({
        "groups": len(rows),
        "wazuh": sum(1 for x in rows if isinstance(x, dict) and _sxdr20_detection_source(x) == "wazuh"),
        "suricata": sum(1 for x in rows if isinstance(x, dict) and _sxdr20_detection_source(x) == "suricata"),
        "high": sum(1 for x in rows if isinstance(x, dict) and _sxdr20_i(x.get("risk_score"), 0) >= 75),
        "linked": sum(1 for x in rows if isinstance(x, dict) and x.get("case_id")),
        "phase20_rollup": True,
    })
    out["summary"], out["total"], out["phase20a"] = summary, len(rows), True
    return out

def _sxdr20_case_payload(payload):
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    c = out.get("case") if isinstance(out.get("case"), dict) else out
    if isinstance(c, dict):
        for k in ("groups", "host_groups", "network_groups", "alerts", "evidence_groups"):
            if isinstance(c.get(k), list):
                c[k] = _sxdr20_rollup(c[k])
        groups = []
        for k in ("groups", "host_groups", "network_groups", "alerts"):
            if isinstance(c.get(k), list):
                groups.extend([x for x in c[k] if isinstance(x, dict)])
        seen, ded = set(), []
        for g in groups:
            gid = _sxdr20_s(g.get("id") or g.get("group_id") or g.get("aggregation_key"))
            if gid and gid in seen:
                continue
            if gid:
                seen.add(gid)
            ded.append(g)
        if ded:
            host = [x for x in ded if _sxdr20_detection_source(x) != "suricata"]
            net = [x for x in ded if _sxdr20_detection_source(x) == "suricata"]
            c["groups"], c["host_groups"], c["network_groups"] = ded, host, net
            c["wazuh_alerts"], c["suricata_alerts"] = len(host), len(net)
            c["is_hybrid"] = bool(host and net)
            if host and net:
                c["case_type"] = c.get("case_type") or "hybrid"
                c["type_ar"] = c.get("type_ar") or "هجينة"
        for k in ("timeline", "events", "samples"):
            if isinstance(c.get(k), list):
                c[k] = [_sxdr20_row(x) for x in c[k] if isinstance(x, dict)]
    if isinstance(out.get("case"), dict):
        out["case"] = c
    out["phase20a"] = True
    return out

def _sxdr20_case_list(payload):
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        out = dict(payload)
        out["items"] = [_sxdr20_row(x) if isinstance(x, dict) else x for x in out["items"]]
        out["phase20a"] = True
        return out
    return payload

def _sxdr20_wrap():
    g = globals()
    targets = [
        ("alerts_payload", _sxdr20_alert_payload, "_sxdr20_alerts_payload_wrapped"),
        ("case_detail_payload", _sxdr20_case_payload, "_sxdr20_case_detail_payload_wrapped"),
        ("fast_cases_payload", _sxdr20_case_list, "_sxdr20_fast_cases_payload_wrapped"),
        ("_cases_from_index_file_direct", _sxdr20_case_list, "_sxdr20_index_cases_wrapped"),
    ]
    for name, normalizer, flag in targets:
        if callable(g.get(name)) and not g.get(flag):
            g[flag] = True
            orig = g[name]
            def make(o, n):
                def wrapper(*args, **kwargs):
                    return n(o(*args, **kwargs))
                return wrapper
            g[name] = make(orig, normalizer)

try:
    _sxdr20_wrap()
except Exception as e:
    try:
        logger.warning("Phase20A wrapping failed: %s", e)
    except Exception:
        pass

@router.get("/operations/suricata/diagnostics")
def operations_suricata_diagnostics(period: str = Query("7d")) -> Dict[str, Any]:
    import json as _json
    from pathlib import Path as _Path
    from datetime import datetime as _dt, timezone as _tz

    paths = [_Path("/var/log/suricata/eve.json"), _Path("/app/data/suricata-logs/eve.json"), _Path("data/suricata-logs/eve.json")]
    eve = next((x for x in paths if x.exists()), None)
    file_status, types, alert_count, samples = {"exists": False}, {}, 0, []

    if eve:
        st = eve.stat()
        file_status = {"exists": True, "path": str(eve), "size_mb": round(st.st_size/1024/1024, 3), "mtime": _dt.fromtimestamp(st.st_mtime, _tz.utc).isoformat()}
        try:
            with eve.open("rb") as f:
                f.seek(0, 2); size = f.tell(); f.seek(max(0, size - 2_000_000))
                chunk = f.read().decode("utf-8", errors="ignore")
            for line in chunk.splitlines()[-800:]:
                try:
                    ev = _json.loads(line)
                except Exception:
                    continue
                et = _sxdr20_s(ev.get("event_type") or "unknown")
                types[et] = types.get(et, 0) + 1
                if et == "alert":
                    alert_count += 1
                if len(samples) < 8 and et in ("alert", "http", "dns", "flow", "tls"):
                    samples.append({"timestamp": ev.get("timestamp"), "event_type": et, "src_ip": ev.get("src_ip"), "dest_ip": ev.get("dest_ip"), "proto": ev.get("proto"), "signature": ((ev.get("alert") or {}).get("signature") if isinstance(ev.get("alert"), dict) else None)})
        except Exception as e:
            file_status["read_error"] = str(e)

    try:
        a = alerts_payload(period=period, include_telemetry=False, limit=5000, compact=True)
        rows = a.get("items") or a.get("groups") or []
        rows = [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    except Exception:
        rows = []

    return {
        "type": "suricata_diagnostics",
        "period": period,
        "generated_at": _dt.now(_tz.utc).isoformat(),
        "eve_file": file_status,
        "eve_tail_event_types": types,
        "eve_tail_alert_count": alert_count,
        "pipeline": {
            "visible_groups": len(rows),
            "suricata_groups": sum(1 for x in rows if _sxdr20_detection_source(x) == "suricata"),
            "wazuh_groups": sum(1 for x in rows if _sxdr20_detection_source(x) == "wazuh"),
        },
        "samples": samples,
    }

@router.get("/operations/phase20/status")
def operations_phase20_status(period: str = Query("7d")) -> Dict[str, Any]:
    try:
        a = alerts_payload(period=period, include_telemetry=False, limit=5000, compact=True)
        rows = a.get("items") or a.get("groups") or []
        rows = [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    except Exception:
        rows = []
    return {"type": "phase20_status", "period": period, "phase20a": True, "summary": {
        "groups": len(rows),
        "wazuh": sum(1 for x in rows if _sxdr20_detection_source(x) == "wazuh"),
        "suricata": sum(1 for x in rows if _sxdr20_detection_source(x) == "suricata"),
        "sca_rollups": sum(1 for x in rows if x.get("rolled_up")),
        "high": sum(1 for x in rows if _sxdr20_i(x.get("risk_score"), 0) >= 75),
    }}
# ===================== END SXDR PHASE20A CORE LOGIC PATCH =====================


# S-XDR FINAL HYBRID GUARD HELPERS
def _sxdr_final_count(v):
    try:
        if isinstance(v, list):
            return len(v)
        if isinstance(v, dict):
            return len(v)
        return int(v or 0)
    except Exception:
        return 0


def _sxdr_final_case_title(asset, host_count, net_count):
    asset = str(asset or "الأصل")
    if host_count > 0 and net_count > 0:
        return f"ترابط أدلة جهاز وشبكة على {asset}"
    if net_count > 0:
        return f"إشارة شبكة مهمة مرتبطة بـ {asset}"
    return f"إشارة جهاز مهمة على {asset}"


def _sxdr_final_scoring_text(c):
    try:
        return json.dumps(c, ensure_ascii=False).lower()
    except Exception:
        return str(c).lower()


def _sxdr_final_confirmed_compromise(c):
    text = _sxdr_final_scoring_text(c)
    terms = (
        "confirmed compromise",
        "confirmed_compromise",
        "compromise confirmed",
        "malware executed",
        "ransomware",
        "data exfiltration",
        "credential theft",
        "privilege escalation",
        "rootkit",
        "persistence",
        "lateral movement",
    )
    return bool(c.get("confirmed_compromise") or c.get("compromise_confirmed") or any(x in text for x in terms))


def _sxdr_final_severe_impact(c):
    text = _sxdr_final_scoring_text(c)
    terms = (
        "service unavailable",
        "data loss",
        "destructive",
        "business critical",
        "production outage",
        "critical asset",
        "high impact",
    )
    return bool(c.get("severe_impact") or c.get("critical_impact") or any(x in text for x in terms))


def _sxdr_final_hybrid_guard_case(c):
    if not isinstance(c, dict):
        return c

    host_count = _sxdr_final_count(c.get("host_groups") or c.get("host_evidence") or c.get("wazuh_groups"))
    net_count = _sxdr_final_count(c.get("network_groups") or c.get("network_evidence") or c.get("suricata_groups"))

    real_hybrid = host_count > 0 and net_count > 0
    c["is_hybrid"] = real_hybrid

    old_type = str(c.get("case_type") or c.get("type") or "").lower()
    asset = c.get("asset") or c.get("target") or c.get("agent") or ""

    sources = c.get("effective_sources") or c.get("sources") or []
    if not isinstance(sources, list):
        sources = [str(sources)]

    clean_sources = []
    for src in sources:
        s = str(src).lower()
        if s == "suricata" and net_count <= 0:
            continue
        if s == "wazuh" and host_count <= 0:
            continue
        if s and s not in clean_sources:
            clean_sources.append(s)

    if host_count > 0 and "wazuh" not in clean_sources:
        clean_sources.append("wazuh")
    if net_count > 0 and "suricata" not in clean_sources:
        clean_sources.append("suricata")

    c["effective_sources"] = clean_sources
    c["sources"] = clean_sources

    if real_hybrid:
        if old_type in {"", "case", "critical_signal", "endpoint_signal", "host_signal"}:
            c["case_type"] = "hybrid_correlation"
        # لا نغيّر عنوان هجين صحيح موجود، فقط إن كان فارغًا
        if not c.get("title_ar"):
            c["title_ar"] = _sxdr_final_case_title(asset, host_count, net_count)
    else:
        if old_type in {"hybrid", "hybrid_correlation", "hybrid_investigation"}:
            c["case_type"] = "network_signal" if net_count > 0 and host_count <= 0 else "endpoint_signal"
            c["title_ar"] = _sxdr_final_case_title(asset, host_count, net_count)

    # S-XDR FINAL RISK CALIBRATION GUARD
    # Hybrid does not always mean critical 100. Keep confidence high, calibrate risk.
    try:
        risk_now = int(c.get("risk_score") or c.get("risk") or 0)
    except Exception:
        risk_now = 0

    confirmed = _sxdr_final_confirmed_compromise(c)
    severe = _sxdr_final_severe_impact(c)
    risk_cap = 100 if (confirmed and severe and real_hybrid) else (89 if (real_hybrid or confirmed or severe) else 79)
    calibrated_risk = min(risk_now, risk_cap)
    if calibrated_risk != risk_now:
        c["risk_score"] = calibrated_risk
        if "risk" in c:
            c["risk"] = calibrated_risk
        c["risk_level"] = "critical" if calibrated_risk >= 90 else ("very_high" if calibrated_risk >= 80 else ("high" if calibrated_risk >= 70 else ("medium" if calibrated_risk >= 40 else "low")))
        c["risk_calibrated"] = True
        c["risk_calibration_reason_ar"] = "تمت معايرة الخطر لأن الترابط أو المصدر الواحد لا يكفي للوصول إلى Critical دون اختراق مؤكد وأثر حرج واضح."

    try:
        conf_now = int(c.get("confidence_score") if c.get("confidence_score") is not None else c.get("confidence") or 0)
    except Exception:
        conf_now = 0
    identity_uncertain = bool(c.get("identity_mapped") is False and str(c.get("asset_kind") or "") in {"internal_ip", "external_observable"})
    conf_cap = 70 if identity_uncertain else (95 if real_hybrid else 85)
    if confirmed and severe and real_hybrid:
        conf_cap = 100
    calibrated_conf = min(conf_now, conf_cap) if conf_now else conf_now
    if calibrated_conf and calibrated_conf != conf_now:
        c["confidence_score"] = calibrated_conf
        if "confidence" in c:
            c["confidence"] = calibrated_conf

    return c


# S-XDR EVIDENCE ZIP EXPORT ENDPOINT
@router.get("/operations/cases/{case_id}/evidence.zip")
def sxdr_export_case_evidence_zip(case_id: str, password: str = "sxdr", _user=Depends(require_permission("view_reports", "view_cases"))):
    import io
    import os
    import json
    import zipfile
    from pathlib import Path
    from datetime import datetime, timezone
    from fastapi.responses import StreamingResponse

    safe_case = "".join(ch for ch in str(case_id) if ch.isalnum() or ch in "-_")[:80] or "case"
    generated_at = datetime.now(timezone.utc).isoformat()

    data_roots = []
    for raw in [
        os.environ.get("SXDR_DATA_DIR"),
        "/app/data",
        "data",
        "/data",
    ]:
        if raw:
            rp = Path(raw)
            if rp.exists() and rp.is_dir():
                data_roots.append(rp)

    # إزالة التكرار
    unique_roots = []
    seen_roots = set()
    for r in data_roots:
        key = str(r.resolve())
        if key not in seen_roots:
            seen_roots.add(key)
            unique_roots.append(r)

    needles = [safe_case.encode("utf-8"), str(case_id).encode("utf-8")]
    matched = []

    def file_contains_case(path: Path) -> bool:
        try:
            if not path.is_file():
                return False
            if path.stat().st_size > 8 * 1024 * 1024:
                return False
            with path.open("rb") as f:
                data = f.read()
            return any(n and n in data for n in needles)
        except Exception:
            return False

    allowed_suffixes = {".json", ".jsonl", ".log", ".txt", ".ndjson"}
    for root in unique_roots:
        try:
            for fp in root.rglob("*"):
                if len(matched) >= 120:
                    break
                if fp.suffix.lower() not in allowed_suffixes:
                    continue
                if file_contains_case(fp):
                    matched.append(fp)
        except Exception:
            continue

    buf = io.BytesIO()

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        manifest = {
            "type": "sxdr_case_evidence_zip",
            "case_id": str(case_id),
            "generated_at": generated_at,
            "encrypted": False,
            "password_parameter_received": bool(password),
            "note_ar": "هذا الأرشيف يجمع ملفات الأدلة والسجلات المرتبطة بالقضية من مخزن بيانات S-XDR. لا يتم حذف أو تعديل أي بيانات.",
            "matched_files": [str(x) for x in matched],
        }

        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        z.writestr(
            "README_AR.txt",
            (
                "حزمة أدلة S-XDR\n"
                f"رقم القضية: {case_id}\n"
                f"وقت التصدير: {generated_at}\n\n"
                "تحتوي هذه الحزمة على الملفات التي وُجد بداخلها رقم القضية في مخزن البيانات.\n"
                "تستخدم للمراجعة، التدقيق، أو إرفاقها مع تقرير القضية.\n"
            ),
        )

        if not matched:
            z.writestr(
                "NO_MATCHING_FILES_FOUND.txt",
                "لم يتم العثور على ملفات أدلة تحتوي رقم القضية داخل مخزن البيانات. تحقق من توليد evidence bundle أو سجلات الاستجابة.\n",
            )

        for fp in matched:
            try:
                root_name = "data"
                rel = None
                for root in unique_roots:
                    try:
                        rel = fp.relative_to(root)
                        root_name = root.name or "data"
                        break
                    except Exception:
                        pass
                arcname = f"matched_files/{root_name}/{rel or fp.name}"
                z.write(fp, arcname=str(arcname))
            except Exception as exc:
                z.writestr(f"errors/{fp.name}.txt", f"Failed to include {fp}: {exc}")

    buf.seek(0)
    headers = {
        "Content-Disposition": f'attachment; filename="sxdr-evidence-case-{safe_case}.zip"',
        "X-SXDR-Zip-Encrypted": "false",
        "X-SXDR-Zip-Password-Hint": "not-encrypted",
    }
    try:
        from app.api.settings_routes import append_audit
        append_audit(
            "evidence_zip.export",
            actor=actor_from_user(_user),
            target=f"sxdr-evidence-case-{safe_case}.zip",
            target_type="evidence_zip",
            result="success",
            case_id=str(case_id),
            severity="medium",
            details={"matched_files": len(matched), "encrypted": False, "filename": f"sxdr-evidence-case-{safe_case}.zip"},
        )
    except Exception:
        pass

    return StreamingResponse(buf, media_type="application/zip", headers=headers)
