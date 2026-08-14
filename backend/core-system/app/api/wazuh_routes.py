from __future__ import annotations

import time
import base64
import json
import os
import ssl
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from fastapi import APIRouter, Depends, Query

from app.services import ServiceContext

router = APIRouter(prefix="/wazuh", tags=["wazuh"])

_LAST_GOOD_INDEXER_URL: Optional[str] = None
_LAST_GOOD_API_URL: Optional[str] = None
_LAST_GOOD_AGENTS: List[Dict[str, Any]] = []
_LAST_INVENTORY_REFRESH_TS: float = 0.0
INVENTORY_REFRESH_INTERVAL = int(os.getenv("WAZUH_INVENTORY_REFRESH_SECONDS", "60"))

SNAPSHOT_HASH_KEY = "sxdr:wazuh:agent_snapshots"
SNAPSHOT_INDEX_KEY = "sxdr:wazuh:agent_snapshot_index"


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _env_first(*names: str, default: Optional[str] = None) -> Optional[str]:
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return default


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _candidate_wazuh_api_urls() -> List[str]:
    values = [
        _LAST_GOOD_API_URL,
        _env_first("WAZUH_API_URL", "WAZUH_MANAGER_API_URL"),
        "https://wazuh.manager:55000",
        "https://single-node-wazuh.manager-1:55000",
        "https://localhost:55000",
    ]
    seen = set()
    result = []
    for value in values:
        if value:
            value = value.rstrip("/")
            if value not in seen:
                seen.add(value)
                result.append(value)
    return result


def _wazuh_api_auth() -> Tuple[str, str, bool]:
    user = _env_first(
        "WAZUH_API_USER",
        "WAZUH_USER",
        "WAZUH_USERNAME",
        default="",
    ) or ""

    password = _env_first(
        "WAZUH_API_PASSWORD",
        "WAZUH_PASSWORD",
        default="",
    ) or ""

    verify_tls = _bool_env("WAZUH_API_VERIFY_TLS", default=False)
    return user, password, verify_tls


def _ssl_context(verify_tls: bool):
    if verify_tls:
        return None
    return ssl._create_unverified_context()


def _http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    verify_tls: bool = False,
    timeout: int = 20,
) -> bytes:
    req = Request(url, data=data, headers=headers or {}, method=method)
    with urlopen(req, context=_ssl_context(verify_tls), timeout=timeout) as resp:
        return resp.read()


def _http_json(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    verify_tls: bool = False,
    timeout: int = 20,
) -> Dict[str, Any]:
    raw = _http_request(
        method,
        url,
        headers=headers,
        data=data,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    return json.loads(raw.decode("utf-8"))


def _http_text(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    verify_tls: bool = False,
    timeout: int = 20,
) -> str:
    raw = _http_request(
        method,
        url,
        headers=headers,
        data=data,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    return raw.decode("utf-8")


def _basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _get_wazuh_api_session() -> Tuple[str, str, bool]:
    global _LAST_GOOD_API_URL

    user, password, verify_tls = _wazuh_api_auth()
    last_error: Optional[Exception] = None

    candidates = _candidate_wazuh_api_urls()

    for base_url in candidates:
        try:
            token = _http_text(
                "POST",
                f"{base_url}/security/user/authenticate?raw=true",
                headers={"Authorization": _basic_auth_header(user, password)},
                data=b"",
                verify_tls=verify_tls,
                timeout=3,
            ).strip().strip('"')

            if token:
                _LAST_GOOD_API_URL = base_url
                return base_url, token, verify_tls
        except (HTTPError, URLError, OSError, ValueError) as exc:
            last_error = exc
            continue

    raise RuntimeError(f"failed to authenticate to Wazuh API: {last_error}")

def _fetch_manager_agents() -> List[Dict[str, Any]]:
    base_url, token, verify_tls = _get_wazuh_api_session()

    params = urlencode(
        {
            "limit": 5000,
            "select": "id,name,ip,status,lastKeepAlive",
        }
    )

    payload = _http_json(
        "GET",
        f"{base_url}/agents?{params}",
        headers={"Authorization": f"Bearer {token}"},
        verify_tls=verify_tls,
        timeout=5,
    )

    items = payload.get("data", {}).get("affected_items", []) or []
    return [item for item in items if str(item.get("id")) != "000"]

def _agent_name_from_alert(alert: Dict[str, Any]) -> str:
    raw = alert.get("raw") or {}
    agent = raw.get("agent") or {}
    if isinstance(agent, dict):
        return (
            str(agent.get("name") or agent.get("id") or "").strip()
            or str(alert.get("agent") or "").strip()
            or "unknown-agent"
        )
    return str(alert.get("agent") or "").strip() or "unknown-agent"


def _agent_id_from_alert(alert: Dict[str, Any]) -> Optional[str]:
    raw = alert.get("raw") or {}
    agent = raw.get("agent") or {}
    if isinstance(agent, dict):
        value = agent.get("id")
        return str(value).strip() if value else None
    return None


def _agent_ip_from_alert(alert: Dict[str, Any]) -> Optional[str]:
    raw = alert.get("raw") or {}
    agent = raw.get("agent") or {}
    if isinstance(agent, dict):
        value = agent.get("ip")
        if value:
            return str(value).strip()
    src_ip = alert.get("src_ip")
    return str(src_ip).strip() if src_ip else None


def _agent_hostname_from_alert(alert: Dict[str, Any]) -> Optional[str]:
    raw = alert.get("raw") or {}
    pre = raw.get("predecoder") or {}
    if isinstance(pre, dict):
        value = pre.get("hostname")
        if value:
            return str(value).strip()
    return None


def _rule_groups(alert: Dict[str, Any]) -> List[str]:
    raw = alert.get("raw") or {}
    rule = raw.get("rule") or {}
    if isinstance(rule, dict):
        groups = rule.get("groups") or []
        if isinstance(groups, list):
            return [str(x) for x in groups if x]
    return []


def _mitre(alert: Dict[str, Any]) -> Dict[str, Any]:
    raw = alert.get("raw") or {}
    rule = raw.get("rule") or {}
    if isinstance(rule, dict):
        m = rule.get("mitre") or {}
        if isinstance(m, dict):
            return {
                "id": m.get("id") or [],
                "tactic": m.get("tactic") or [],
                "technique": m.get("technique") or [],
            }
    return {"id": [], "tactic": [], "technique": []}


def _alert_title_ar(alert: Dict[str, Any]) -> str:
    rule = str(alert.get("rule") or "").lower()
    groups = alert.get("groups") or []

    if "authentication_failed" in groups or "failed login" in rule:
        return "محاولة تسجيل دخول فاشلة"

    if "promisc" in groups or "promiscuous" in rule:
        return "تشغيل وضع مراقبة الشبكة"

    if "apparmor" in rule:
        return "رفض صلاحية بواسطة AppArmor"

    if "systemd" in rule and "service exited" in rule:
        return "خدمة خرجت بسبب فشل"

    if "sudo" in rule:
        return "نشاط متعلق بامتيازات sudo"

    return "تنبيه أمني على الجهاز"


def _alert_category_ar(alert: Dict[str, Any]) -> str:
    groups = alert.get("groups") or []

    if "authentication_failed" in groups:
        return "هوية / تسجيل دخول"
    if "promisc" in groups:
        return "شبكة / مراقبة"
    if "apparmor" in groups:
        return "حماية النظام"
    if "syslog" in groups:
        return "سجلات النظام"

    return "تنبيه أمني"


def _normalize_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    normalized = {
        "timestamp": alert.get("timestamp") or "",
        "rule": alert.get("rule") or "Unknown",
        "severity": _safe_int(alert.get("severity"), 0),
        "agent": _agent_name_from_alert(alert),
        "agent_id": _agent_id_from_alert(alert),
        "agent_ip": _agent_ip_from_alert(alert),
        "hostname": _agent_hostname_from_alert(alert),
        "src_ip": alert.get("src_ip"),
        "groups": _rule_groups(alert),
        "mitre": _mitre(alert),
        "raw": alert.get("raw") or {},
    }
    normalized["title_ar"] = _alert_title_ar(normalized)
    normalized["category_ar"] = _alert_category_ar(normalized)
    return normalized


def _parse_ts(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None

    text = str(ts).strip()
    try:
        if text.endswith("Z"):
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        if len(text) > 5 and (text[-5] in {"+", "-"}) and text[-3] != ":":
            text = f"{text[:-2]}:{text[-2:]}"
        return datetime.fromisoformat(text)
    except Exception:
        return None


def _bucket_epoch(ts: Optional[str], bucket_seconds: int) -> int:
    dt = _parse_ts(ts)
    if not dt:
        return 0
    epoch = int(dt.timestamp())
    return epoch - (epoch % max(bucket_seconds, 1))


def _max_timestamp(a: Optional[str], b: Optional[str]) -> str:
    aa = str(a or "")
    bb = str(b or "")
    return aa if aa >= bb else bb


def _prefer_ip(manager_ip: Optional[str], snapshot_ip: Optional[str], alert_ip: Optional[str]) -> Optional[str]:
    if manager_ip and str(manager_ip).strip().lower() not in {"", "any", "none", "null"}:
        return str(manager_ip).strip()
    if snapshot_ip:
        return str(snapshot_ip).strip()
    if alert_ip:
        return str(alert_ip).strip()
    return None


def _group_alerts(alerts: List[Dict[str, Any]], bucket_seconds: int = 300) -> List[Dict[str, Any]]:
    grouped: Dict[Tuple[Any, ...], Dict[str, Any]] = {}

    for alert in alerts:
        groups_tuple = tuple(sorted(alert.get("groups") or []))
        mitre_ids = tuple(sorted((alert.get("mitre") or {}).get("id") or []))

        key = (
            alert.get("agent"),
            alert.get("rule"),
            _safe_int(alert.get("severity"), 0),
            groups_tuple,
            mitre_ids,
            _bucket_epoch(alert.get("timestamp"), bucket_seconds),
        )

        if key not in grouped:
            grouped[key] = {
                "timestamp": alert.get("timestamp") or "",
                "first_seen": alert.get("timestamp") or "",
                "last_seen": alert.get("timestamp") or "",
                "rule": alert.get("rule"),
                "severity": _safe_int(alert.get("severity"), 0),
                "agent": alert.get("agent"),
                "agent_id": alert.get("agent_id"),
                "agent_ip": alert.get("agent_ip"),
                "hostname": alert.get("hostname"),
                "src_ip": alert.get("src_ip"),
                "groups": alert.get("groups") or [],
                "mitre": alert.get("mitre") or {"id": [], "tactic": [], "technique": []},
                "title_ar": alert.get("title_ar"),
                "category_ar": alert.get("category_ar"),
                "count": 1,
                "raw": alert.get("raw") or {},
            }
            continue

        item = grouped[key]
        item["count"] += 1
        item["first_seen"] = min(str(item["first_seen"]), str(alert.get("timestamp") or ""))
        item["last_seen"] = max(str(item["last_seen"]), str(alert.get("timestamp") or ""))
        item["timestamp"] = item["last_seen"]

        if not item.get("agent_id") and alert.get("agent_id"):
            item["agent_id"] = alert.get("agent_id")
        if not item.get("agent_ip") and alert.get("agent_ip"):
            item["agent_ip"] = alert.get("agent_ip")
        if not item.get("hostname") and alert.get("hostname"):
            item["hostname"] = alert.get("hostname")
        if not item.get("src_ip") and alert.get("src_ip"):
            item["src_ip"] = alert.get("src_ip")

    out = list(grouped.values())
    out.sort(key=lambda x: str(x.get("last_seen") or ""), reverse=True)
    return out


def _build_alert_metrics(alerts: List[Dict[str, Any]], bucket_seconds: int = 300) -> Dict[str, Dict[str, Any]]:
    """
    Important change:
    - metrics for endpoint inventory are now based on DISTINCT PATTERNS
      not raw hits and not timeline buckets.
    """
    pattern_summaries = _summarize_patterns(alerts)

    grouped: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "alerts_count": 0,
            "max_severity": 0,
            "last_rule": "Unknown",
            "last_seen": "",
            "agent_id": None,
            "ip": None,
            "hostname": None,
        }
    )

    for alert in pattern_summaries:
        name = str(alert.get("agent") or "unknown-agent")
        entry = grouped[name]

        # هنا نحسب عدد الأنماط distinct patterns وليس raw hits
        entry["alerts_count"] += 1
        entry["agent_id"] = alert.get("agent_id") or entry["agent_id"]
        entry["ip"] = alert.get("agent_ip") or entry["ip"]
        entry["hostname"] = alert.get("hostname") or entry["hostname"]

        ts = str(alert.get("last_seen") or "")
        sev = _safe_int(alert.get("severity"), 0)
        rule_display = str(alert.get("title_ar") or alert.get("rule") or "Unknown")

        entry["max_severity"] = max(entry["max_severity"], sev)

        if ts and ts > entry["last_seen"]:
            entry["last_seen"] = ts
            entry["last_rule"] = rule_display

    return grouped


def _status_with_fallback(status: str, last_seen: str) -> str:
    current = str(status or "unknown").lower()
    if current and current != "unknown":
        return current

    dt = _parse_ts(last_seen)
    if not dt:
        return "unknown"

    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    age_seconds = (now - dt).total_seconds()
    if age_seconds <= 900:
        return "active"

    return "unknown"


def _redis_hgetall_safe(ctx: ServiceContext) -> Dict[str, str]:
    try:
        raw = ctx.store.r.hgetall(SNAPSHOT_HASH_KEY) or {}
        decoded: Dict[str, str] = {}
        for k, v in raw.items():
            key = k.decode() if isinstance(k, bytes) else str(k)
            value = v.decode() if isinstance(v, bytes) else str(v)
            decoded[key] = value
        return decoded
    except Exception:
        return {}


def _load_snapshots(ctx: ServiceContext) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    raw = _redis_hgetall_safe(ctx)
    for name, payload in raw.items():
        try:
            out[name] = json.loads(payload)
        except Exception:
            continue
    return out


def _save_snapshot(ctx: ServiceContext, snapshot: Dict[str, Any]) -> None:
    name = str(snapshot.get("name") or "").strip()
    if not name:
        return

    try:
        ctx.store.r.hset(SNAPSHOT_HASH_KEY, name, json.dumps(snapshot))
        ctx.store.r.sadd(SNAPSHOT_INDEX_KEY, name)
    except Exception:
        pass


def _merge_alert_metrics_into_snapshot(current: Dict[str, Any], metric: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(current)

    if metric.get("agent_id"):
        merged["agent_id"] = metric.get("agent_id")
    if metric.get("ip"):
        merged["ip"] = metric.get("ip")
    if metric.get("hostname"):
        merged["hostname"] = metric.get("hostname")
    if metric.get("last_seen"):
        merged["last_seen"] = _max_timestamp(merged.get("last_seen"), metric.get("last_seen"))

    # هنا كان الخطأ: كنا نستعمل max في alerts_count فيبقى raw count القديم عالقًا
    if "alerts_count" in metric:
        merged["alerts_count"] = _safe_int(
            metric.get("alerts_count"),
            _safe_int(merged.get("alerts_count"), 0),
        )

    merged["max_severity"] = max(
        _safe_int(merged.get("max_severity"), 0),
        _safe_int(metric.get("max_severity"), 0),
    )

    if metric.get("last_rule") and metric.get("last_rule") != "Unknown":
        merged["last_rule"] = metric.get("last_rule")

    return merged


def _refresh_snapshots_from_alerts(
    ctx: ServiceContext,
    alert_metrics: Dict[str, Dict[str, Any]],
    snapshots: Dict[str, Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    updated = dict(snapshots)

    for name, metric in alert_metrics.items():
        current = updated.get(name) or {
            "name": name,
            "agent_id": None,
            "ip": None,
            "hostname": name,
            "last_seen": "",
            "alerts_count": 0,
            "max_severity": 0,
            "last_rule": "Unknown",
            "status": "unknown",
        }

        merged = _merge_alert_metrics_into_snapshot(current, metric)
        merged["name"] = name
        merged["status"] = _status_with_fallback(
            str(merged.get("status") or "unknown"),
            str(merged.get("last_seen") or ""),
        )
        updated[name] = merged
        _save_snapshot(ctx, merged)

    return updated


def _manager_agent_to_summary(
    manager_agent: Dict[str, Any],
    snapshot: Dict[str, Any],
    alert_metric: Dict[str, Any],
) -> Dict[str, Any]:
    name = str(manager_agent.get("name") or "").strip()

    last_seen = _max_timestamp(
        manager_agent.get("lastKeepAlive"),
        _max_timestamp(snapshot.get("last_seen"), alert_metric.get("last_seen")),
    )

    status = _status_with_fallback(
        str(manager_agent.get("status") or snapshot.get("status") or "unknown"),
        last_seen,
    )

    current_grouped_count = _safe_int(
        alert_metric.get("alerts_count"),
        _safe_int(snapshot.get("alerts_count"), 0),
    )

    return {
        "name": name,
        "agent_id": str(
            manager_agent.get("id")
            or snapshot.get("agent_id")
            or alert_metric.get("agent_id")
            or ""
        ).strip() or None,
        "ip": _prefer_ip(
            manager_agent.get("ip"),
            snapshot.get("ip"),
            alert_metric.get("ip"),
        ),
        "hostname": (
            snapshot.get("hostname")
            or alert_metric.get("hostname")
            or name
        ),
        "last_seen": last_seen,
        "alerts_count": current_grouped_count,
        "max_severity": max(
            _safe_int(snapshot.get("max_severity"), 0),
            _safe_int(alert_metric.get("max_severity"), 0),
        ),
        "last_rule": (
            alert_metric.get("last_rule")
            if alert_metric.get("last_rule") and alert_metric.get("last_rule") != "Unknown"
            else snapshot.get("last_rule") or "Unknown"
        ),
        "status": status,
    }

def _fallback_agents_from_snapshots(
    snapshots: Dict[str, Dict[str, Any]],
    limit: int,
    include_manager: bool = False,
) -> List[Dict[str, Any]]:
    items = list(snapshots.values())
    if not include_manager:
        items = [item for item in items if str(item.get("name") or "").lower() != "wazuh.manager"]

    items = sorted(
        items,
        key=lambda item: (
            0 if item.get("status") == "active" else 1,
            -_safe_int(item.get("alerts_count"), 0),
            -_safe_int(item.get("max_severity"), 0),
            item.get("name") or "",
        ),
    )[:limit]
    return items


def _load_agents_inventory(
    ctx: ServiceContext,
    limit: int,
    include_manager: bool = False,
    live: bool = False,
) -> List[Dict[str, Any]]:
    global _LAST_GOOD_AGENTS, _LAST_INVENTORY_REFRESH_TS

    raw_alerts = ctx.store.get_latest("wazuh")
    normalized_alerts = [_normalize_alert(alert) for alert in raw_alerts]
    alert_metrics = _build_alert_metrics(normalized_alerts, bucket_seconds=300)

    snapshots = _load_snapshots(ctx)
    snapshots = _refresh_snapshots_from_alerts(ctx, alert_metrics, snapshots)

    snapshot_items = _fallback_agents_from_snapshots(
        snapshots,
        limit=limit,
        include_manager=include_manager,
    )

    # الافتراضي السريع: لا نسأل Wazuh live إلا إذا طلبنا ذلك صراحة
    if not live:
        if snapshot_items:
            _LAST_GOOD_AGENTS = snapshot_items
            return snapshot_items

        if _LAST_GOOD_AGENTS:
            items = _LAST_GOOD_AGENTS[:limit]
            if not include_manager:
                items = [item for item in items if str(item.get("name") or "").lower() != "wazuh.manager"]
            return items[:limit]

        return []

    now = time.time()
    if snapshot_items and (now - _LAST_INVENTORY_REFRESH_TS) < INVENTORY_REFRESH_INTERVAL:
        _LAST_GOOD_AGENTS = snapshot_items
        return snapshot_items

    try:
        manager_agents = _fetch_manager_agents()

        items: List[Dict[str, Any]] = []
        for agent in manager_agents:
            name = str(agent.get("name") or "").strip()
            if not include_manager and name.lower() == "wazuh.manager":
                continue

            snapshot = snapshots.get(name, {})
            metric = alert_metrics.get(name, {})
            merged = _manager_agent_to_summary(agent, snapshot, metric)
            items.append(merged)
            _save_snapshot(ctx, merged)

        items = sorted(
            items,
            key=lambda item: (
                0 if item["status"] == "active" else 1,
                -_safe_int(item["alerts_count"], 0),
                -_safe_int(item["max_severity"], 0),
                item["name"] or "",
            ),
        )[:limit]

        if items:
            _LAST_GOOD_AGENTS = items
            _LAST_INVENTORY_REFRESH_TS = now
            return items

    except Exception:
        # حتى لا نعيد المحاولة الثقيلة كل طلب
        _LAST_INVENTORY_REFRESH_TS = now

    if snapshot_items:
        _LAST_GOOD_AGENTS = snapshot_items
        return snapshot_items

    if _LAST_GOOD_AGENTS:
        items = _LAST_GOOD_AGENTS[:limit]
        if not include_manager:
            items = [item for item in items if str(item.get("name") or "").lower() != "wazuh.manager"]
        return items[:limit]

    return []

@router.get("/alerts/latest")
def wazuh_alerts_latest(
    limit: int = Query(20, ge=1, le=300),
    mode: str = Query("summary"),
    bucket_seconds: int = Query(300, ge=60, le=3600),
    include_manager: bool = Query(False),
    include_operational: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    raw_alerts = ctx.store.get_latest("wazuh")
    items = [_normalize_alert(alert) for alert in raw_alerts]

    if not include_manager:
        items = [item for item in items if str(item.get("agent") or "").lower() != "wazuh.manager"]

    if not include_operational:
        items = [item for item in items if not _is_operational_alert(item)]

    if mode == "timeline":
        items = _group_alerts(items, bucket_seconds=bucket_seconds)
    else:
        items = _summarize_patterns(items)

    items = items[:limit]
    return {"alerts": items, "total": len(items)}



@router.get("/agents")
def wazuh_agents(
    limit: int = Query(100, ge=1, le=500),
    include_manager: bool = Query(False),
    live: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    items = _load_agents_inventory(
        ctx=ctx,
        limit=limit,
        include_manager=include_manager,
        live=live,
    )
    return {"agents": items, "total": len(items)}

@router.get("/agents/{agent_name}")
def wazuh_agent_summary(
    agent_name: str,
    live: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    items = _load_agents_inventory(
        ctx=ctx,
        limit=5000,
        include_manager=True,
        live=live,
    )
    target = next((item for item in items if item.get("name") == agent_name), None)

    if not target:
        snapshots = _load_snapshots(ctx)
        target = snapshots.get(agent_name)

    if not target:
        return {
            "agent": {
                "name": agent_name,
                "agent_id": None,
                "ip": None,
                "hostname": None,
                "last_seen": "",
                "alerts_count": 0,
                "max_severity": 0,
                "last_rule": "Unknown",
                "status": "unknown",
            }
        }

    target["status"] = _status_with_fallback(
        str(target.get("status") or "unknown"),
        str(target.get("last_seen") or ""),
    )
    return {"agent": target}

@router.get("/agents/{agent_name}/alerts")
def wazuh_agent_alerts(
    agent_name: str,
    limit: int = Query(50, ge=1, le=300),
    mode: str = Query("summary"),
    bucket_seconds: int = Query(300, ge=60, le=3600),
    include_operational: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    raw_alerts = ctx.store.get_latest("wazuh")
    filtered_raw = [alert for alert in raw_alerts if _agent_name_from_alert(alert) == agent_name]
    normalized = [_normalize_alert(alert) for alert in filtered_raw]

    if not include_operational:
        normalized = [item for item in normalized if not _is_operational_alert(item)]

    if mode == "timeline":
        items = _group_alerts(normalized, bucket_seconds=bucket_seconds)
    else:
        items = _summarize_patterns(normalized)

    items = items[:limit]
    return {"alerts": items, "total": len(items), "agent": agent_name}

def _is_operational_alert(alert: Dict[str, Any]) -> bool:
    rule = str(alert.get("rule") or "").lower()
    groups = {str(g).lower() for g in (alert.get("groups") or [])}

    if "authentication_success" in groups:
        return True

    if "pam: login session opened" in rule or "pam: login session closed" in rule:
        return True

    if "wazuh server started" in rule or "wazuh agent started" in rule:
        return True

    if "successful sudo to root executed" in rule:
        return True

    return False



def _summarize_patterns(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Collapse repeated alerts into a higher-level pattern summary across the whole window,
    not per 5-minute bucket.
    """
    summarized: Dict[Tuple[Any, ...], Dict[str, Any]] = {}

    for alert in alerts:
        groups_tuple = tuple(sorted(alert.get("groups") or []))
        mitre_ids = tuple(sorted((alert.get("mitre") or {}).get("id") or []))

        key = (
            alert.get("agent"),
            alert.get("rule"),
            _safe_int(alert.get("severity"), 0),
            groups_tuple,
            mitre_ids,
            alert.get("title_ar"),
            alert.get("category_ar"),
        )

        if key not in summarized:
            summarized[key] = {
                "timestamp": alert.get("timestamp") or "",
                "first_seen": alert.get("timestamp") or "",
                "last_seen": alert.get("timestamp") or "",
                "rule": alert.get("rule"),
                "severity": _safe_int(alert.get("severity"), 0),
                "agent": alert.get("agent"),
                "agent_id": alert.get("agent_id"),
                "agent_ip": alert.get("agent_ip"),
                "hostname": alert.get("hostname"),
                "src_ip": alert.get("src_ip"),
                "groups": alert.get("groups") or [],
                "mitre": alert.get("mitre") or {"id": [], "tactic": [], "technique": []},
                "title_ar": alert.get("title_ar"),
                "category_ar": alert.get("category_ar"),
                "count": 1,
                "raw": alert.get("raw") or {},
            }
            continue

        item = summarized[key]
        item["count"] += 1
        item["first_seen"] = min(str(item["first_seen"]), str(alert.get("timestamp") or ""))
        item["last_seen"] = max(str(item["last_seen"]), str(alert.get("timestamp") or ""))
        item["timestamp"] = item["last_seen"]

        if not item.get("agent_id") and alert.get("agent_id"):
            item["agent_id"] = alert.get("agent_id")
        if not item.get("agent_ip") and alert.get("agent_ip"):
            item["agent_ip"] = alert.get("agent_ip")
        if not item.get("hostname") and alert.get("hostname"):
            item["hostname"] = alert.get("hostname")
        if not item.get("src_ip") and alert.get("src_ip"):
            item["src_ip"] = alert.get("src_ip")

    out = list(summarized.values())
    out.sort(key=lambda x: str(x.get("last_seen") or ""), reverse=True)
    return out


def _candidate_wazuh_indexer_urls() -> List[str]:
    values = [
        _LAST_GOOD_INDEXER_URL,
        _env_first("WAZUH_INDEXER_URL", "WAZUH_OPENSEARCH_URL", "OPENSEARCH_URL"),
        "https://wazuh.indexer:9200",
        "https://single-node-wazuh.indexer-1:9200",
        "https://localhost:9200",
    ]
    seen = set()
    result = []
    for value in values:
        if value:
            value = value.rstrip("/")
            if value not in seen:
                seen.add(value)
                result.append(value)
    return result


def _wazuh_indexer_auth() -> Tuple[str, str, bool]:
    user = _env_first(
        "WAZUH_INDEXER_USER",
        "WAZUH_INDEXER_USERNAME",
        "OPENSEARCH_USERNAME",
        "INDEXER_USERNAME",
        default="admin",
    ) or "admin"

    password = _env_first(
        "WAZUH_INDEXER_PASSWORD",
        "OPENSEARCH_PASSWORD",
        "INDEXER_PASSWORD",
        default="admin",
    ) or "admin"

    verify_tls = _bool_env("WAZUH_INDEXER_VERIFY_TLS", default=False)
    return user, password, verify_tls


def _query_wazuh_indexer(body: Dict[str, Any]) -> Dict[str, Any]:
    global _LAST_GOOD_INDEXER_URL

    user, password, verify_tls = _wazuh_indexer_auth()
    headers = {
        "Authorization": _basic_auth_header(user, password),
        "Content-Type": "application/json",
    }
    payload = json.dumps(body).encode("utf-8")
    last_error: Optional[Exception] = None

    for base_url in _candidate_wazuh_indexer_urls():
        try:
            data = _http_json(
                "POST",
                f"{base_url}/wazuh-alerts-*/_search",
                headers=headers,
                data=payload,
                verify_tls=verify_tls,
                timeout=5,
            )
            _LAST_GOOD_INDEXER_URL = base_url
            return data
        except (HTTPError, URLError, OSError, ValueError) as exc:
            last_error = exc
            continue

    raise RuntimeError(f"failed to query Wazuh indexer: {last_error}")


def _normalize_indexer_alert_doc(source: Dict[str, Any]) -> Dict[str, Any]:
    agent = source.get("agent") or {}
    rule = source.get("rule") or {}
    predecoder = source.get("predecoder") or {}
    mitre = rule.get("mitre") or {}

    normalized = {
        "timestamp": source.get("@timestamp") or source.get("timestamp") or "",
        "rule": rule.get("description") or "Unknown",
        "severity": _safe_int(rule.get("level"), 0),
        "agent": str(agent.get("name") or "unknown-agent"),
        "agent_id": agent.get("id"),
        "agent_ip": agent.get("ip"),
        "hostname": predecoder.get("hostname"),
        "src_ip": source.get("src_ip") or source.get("srcip"),
        "groups": rule.get("groups") or [],
        "mitre": {
            "id": mitre.get("id") or [],
            "tactic": mitre.get("tactic") or [],
            "technique": mitre.get("technique") or [],
        },
        "raw": source,
    }
    normalized["title_ar"] = _alert_title_ar(normalized)
    normalized["category_ar"] = _alert_category_ar(normalized)
    return normalized

@router.get("/agents/{agent_name}/alerts/history")
def wazuh_agent_alerts_history(
    agent_name: str,
    limit: int = Query(50, ge=1, le=200),
    page: int = Query(1, ge=1),
    severity_min: int = Query(0, ge=0, le=15),
    q: str = Query(""),
    from_ts: Optional[str] = Query(None),
    to_ts: Optional[str] = Query(None),
):
    must: List[Dict[str, Any]] = []
    filters: List[Dict[str, Any]] = []

    # مطابقة أوسع لاسم الجهاز
    filters.append(
        {
            "bool": {
                "should": [
                    {"term": {"agent.name.keyword": agent_name}},
                    {"match_phrase": {"agent.name": agent_name}},
                    {
                        "wildcard": {
                            "agent.name.keyword": {
                                "value": agent_name,
                                "case_insensitive": True,
                            }
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        }
    )

    if severity_min > 0:
        filters.append({"range": {"rule.level": {"gte": severity_min}}})

    if from_ts or to_ts:
        range_query: Dict[str, Any] = {}
        if from_ts:
            range_query["gte"] = from_ts
        if to_ts:
            range_query["lte"] = to_ts
        filters.append({"range": {"@timestamp": range_query}})

    if q.strip():
        must.append(
            {
                "multi_match": {
                    "query": q.strip(),
                    "fields": [
                        "rule.description",
                        "full_log",
                        "data.title",
                        "data.file",
                        "agent.name",
                    ],
                }
            }
        )

    body = {
        "from": (page - 1) * limit,
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "track_total_hits": True,
        "query": {
            "bool": {
                "must": must,
                "filter": filters,
            }
        },
    }

    data = _query_wazuh_indexer(body)
    hits = data.get("hits", {}).get("hits", []) or []
    total_raw = data.get("hits", {}).get("total", 0)

    if isinstance(total_raw, dict):
        total = _safe_int(total_raw.get("value"), 0)
    else:
        total = _safe_int(total_raw, 0)

    alerts = [_normalize_indexer_alert_doc(hit.get("_source") or {}) for hit in hits]

    return {
        "alerts": alerts,
        "total": total,
        "page": page,
        "limit": limit,
        "agent": agent_name,
    }
