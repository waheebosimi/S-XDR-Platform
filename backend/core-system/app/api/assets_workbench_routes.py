from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from time import time
from typing import Any, Dict, List

from fastapi import APIRouter, Depends

from app.cases.state_store import CaseStateStore
from app.identity.resolver import (
    build_asset_index,
    event_time_dt,
    event_type,
    normalized_severity,
    pick_time,
    resolve_target,
    safe_int,
    safe_str,
    source,
    title,
    src_ip,
    dst_ip,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.response.governance_store import ResponseGovernanceStore
from app.services import ServiceContext

router = APIRouter(prefix="/assets", tags=["assets-workbench"])

# Short in-process cache for expensive asset workbench views.
_ASSET_WORKBENCH_CACHE: Dict[str, Dict[str, Any]] = {}
_ASSET_WORKBENCH_CACHE_TTL = 10


def _asset_wb_cache_get(key: str) -> Any:
    row = _ASSET_WORKBENCH_CACHE.get(key)
    now = time()
    if not row or float(row.get("expires") or 0) <= now:
        if row:
            _ASSET_WORKBENCH_CACHE.pop(key, None)
        return None
    data = deepcopy(row.get("data"))
    if isinstance(data, dict):
        data["cache"] = {"performance_cache": "hit", "performance_key": key}
    return data


def _asset_wb_cache_set(key: str, data: Dict[str, Any], ttl: int = _ASSET_WORKBENCH_CACHE_TTL) -> Dict[str, Any]:
    _ASSET_WORKBENCH_CACHE[key] = {"expires": time() + max(1, int(ttl or _ASSET_WORKBENCH_CACHE_TTL)), "data": deepcopy(data)}
    out = dict(data)
    out["cache"] = {"performance_cache": "store", "performance_key": key}
    return out


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def action_payload(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if isinstance(item, dict):
        return item
    return {}


def action_target(item: Dict[str, Any]) -> str:
    details = item.get("details") if isinstance(item.get("details"), dict) else {}
    return safe_str(item.get("target") or item.get("target_value") or details.get("target_value") or details.get("agent"), "")


def group_events(events: List[Dict[str, Any]], asset_index: Dict[str, Any], limit: int = 12) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        key = "::".join([source(ev), event_type(ev), title(ev), str(normalized_severity(ev))])
        ts = pick_time(ev)
        if key not in groups:
            groups[key] = {
                "title": title(ev),
                "source": source(ev),
                "event_type": event_type(ev),
                "severity": normalized_severity(ev),
                "count": 0,
                "first_seen": ts,
                "last_seen": ts,
                "src_ips": set(),
                "dst_ips": set(),
                "sample": [],
            }
        row = groups[key]
        row["count"] += 1
        row["severity"] = max(safe_int(row.get("severity")), normalized_severity(ev))
        if ts:
            if not row.get("first_seen") or ts < str(row.get("first_seen")):
                row["first_seen"] = ts
            if not row.get("last_seen") or ts > str(row.get("last_seen")):
                row["last_seen"] = ts
        if src_ip(ev):
            row["src_ips"].add(src_ip(ev))
        if dst_ip(ev):
            row["dst_ips"].add(dst_ip(ev))
        if len(row["sample"]) < 5:
            row["sample"].append({"time": ts, "source": source(ev), "title": title(ev), "src_ip": src_ip(ev), "dst_ip": dst_ip(ev)})
    out = []
    for row in groups.values():
        row["src_ips"] = sorted(row["src_ips"])
        row["dst_ips"] = sorted(row["dst_ips"])
        out.append(row)
    return sorted(out, key=lambda x: (safe_int(x.get("severity")), safe_int(x.get("count")), safe_str(x.get("last_seen"))), reverse=True)[:limit]


def _ops_items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("items", "groups", "cases", "data"):
            if isinstance(payload.get(key), list):
                return [x for x in payload.get(key) if isinstance(x, dict)]
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    return []


def _asset_key(value: Any) -> str:
    return safe_str(value, "").strip().lower()


def _row_matches_asset(row: Dict[str, Any], asset: str) -> bool:
    key = _asset_key(asset)
    if not key:
        return False

    direct_fields = [
        row.get("asset"),
        row.get("target"),
        row.get("raw_asset"),
        row.get("agent"),
        row.get("hostname"),
        row.get("host"),
        row.get("target_value"),
        row.get("entity_key"),
    ]

    if any(_asset_key(v) == key for v in direct_fields):
        return True

    for list_key in ("assets", "hostnames", "names", "agents"):
        vals = row.get(list_key)
        if isinstance(vals, list) and key in {_asset_key(v) for v in vals}:
            return True

    return False


def _ops_case_rows_for_asset(asset: str) -> List[Dict[str, Any]]:
    try:
        from app.api import operations_routes as ops

        payload = None
        if callable(getattr(ops, "fast_cases_payload", None)):
            try:
                payload = ops.fast_cases_payload(period="7d", limit=500)
            except TypeError:
                payload = ops.fast_cases_payload(limit=500)

        if payload is None and callable(getattr(ops, "operations_cases", None)):
            try:
                payload = ops.operations_cases(period="7d", limit=500)
            except Exception:
                payload = None

        rows = [x for x in _ops_items(payload) if _row_matches_asset(x, asset)]
        out = []
        for c in rows:
            item = dict(c)
            item["id"] = item.get("id") or item.get("case_id")
            item["case_id"] = item.get("case_id") or item.get("id")
            item["confidence"] = item.get("confidence") if item.get("confidence") is not None else item.get("confidence_score")
            item["updated_at"] = item.get("updated_at") or item.get("last_seen") or item.get("opened_at") or item.get("created_at")
            out.append(item)
        return out
    except Exception:
        return []


def _ops_alert_rows_for_asset(asset: str) -> List[Dict[str, Any]]:
    try:
        from app.api import operations_routes as ops

        payload = ops.alerts_payload(period="7d", include_telemetry=False, limit=5000, compact=True)
        if callable(getattr(ops, "_sxdr17_enrich_alerts_payload", None)):
            payload = ops._sxdr17_enrich_alerts_payload(payload, period="7d", include_lab=False)

        return [x for x in _ops_items(payload) if _row_matches_asset(x, asset)]
    except Exception:
        return []


def _ops_identity_for_asset(asset: str) -> Dict[str, Any]:
    try:
        from app.api import operations_routes as ops

        payload = ops.operations_assets_identity_map(period="7d")
        rows = _ops_items(payload)
        for row in rows:
            if _asset_key(row.get("asset")) == _asset_key(asset):
                return row
    except Exception:
        pass
    return {}


def _alert_row_to_asset_alert(row: Dict[str, Any]) -> Dict[str, Any]:
    samples = row.get("samples") or row.get("events") or []
    sample_rows = []
    if isinstance(samples, list):
        for s in samples[:5]:
            if not isinstance(s, dict):
                continue
            sample_rows.append({
                "time": s.get("timestamp") or s.get("time") or s.get("last_seen"),
                "source": s.get("source") or row.get("source"),
                "title": s.get("title") or s.get("rule") or row.get("title_ar") or row.get("rule"),
                "src_ip": s.get("src_ip"),
                "dst_ip": s.get("dest_ip") or s.get("dst_ip"),
            })

    severity = row.get("severity")
    if severity is None:
        severity = max(1, min(10, int((safe_int(row.get("risk_score")) or 0) / 10)))

    return {
        "title": row.get("title_ar") or row.get("title") or row.get("rule") or "تنبيه",
        "source": row.get("source") or row.get("detection_source") or "unknown",
        "event_type": row.get("event_category") or row.get("classification") or row.get("record_class"),
        "severity": severity,
        "count": row.get("count") or row.get("event_count") or 1,
        "first_seen": row.get("first_seen") or row.get("timestamp"),
        "last_seen": row.get("last_seen") or row.get("updated_at") or row.get("timestamp"),
        "src_ips": row.get("src_ips") or ([] if not row.get("src_ip") else [row.get("src_ip")]),
        "dst_ips": row.get("dest_ips") or row.get("dst_ips") or ([] if not row.get("dest_ip") else [row.get("dest_ip")]),
        "sample": sample_rows,
    }


def _merge_asset_alerts(base: List[Dict[str, Any]], extra_rows: List[Dict[str, Any]], limit: int = 15) -> List[Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}

    def key_of(item: Dict[str, Any]) -> str:
        return "::".join([
            _asset_key(item.get("source")),
            _asset_key(item.get("event_type")),
            _asset_key(item.get("title")),
        ])

    for item in base:
        if isinstance(item, dict):
            merged[key_of(item)] = item

    for row in extra_rows:
        item = _alert_row_to_asset_alert(row)
        k = key_of(item)
        if k not in merged:
            merged[k] = item

    out = list(merged.values())
    out.sort(key=lambda x: (safe_int(x.get("severity")), safe_int(x.get("count")), safe_str(x.get("last_seen"))), reverse=True)
    return out[:limit]


@router.get("/{asset}/workbench")
def asset_workbench(asset: str, ctx: ServiceContext = Depends(get_ctx)) -> Dict[str, Any]:
    cache_key = f"asset_workbench:{asset}"
    cached = _asset_wb_cache_get(cache_key)
    if cached is not None:
        return cached

    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    profiles = asset_index.get("asset_profiles") or {}
    profile = profiles.get(asset) or {"agent": asset, "known_ips": [], "confidence": 0, "needs_review": True}

    ops_identity = _ops_identity_for_asset(asset)
    if ops_identity:
        profile = dict(profile)
        profile["agent"] = profile.get("agent") or asset
        profile["sources"] = sorted(set((profile.get("sources") or []) + (ops_identity.get("sources") or [])))
        profile["known_ips"] = list(dict.fromkeys((profile.get("known_ips") or []) + (ops_identity.get("ips") or [])))
        if not profile.get("agent_id") and (ops_identity.get("agent_ids") or []):
            profile["agent_id"] = (ops_identity.get("agent_ids") or [None])[0]
        if safe_int(profile.get("confidence")) <= 0 and ops_identity.get("sources"):
            profile["confidence"] = 70
            profile["needs_review"] = False

    all_events = [x for x in (wazuh_events + suricata_events) if resolve_target(x, asset_index) == asset]
    all_events_sorted = sorted(all_events, key=lambda x: pick_time(x), reverse=True)
    source_counts = Counter(source(x) for x in all_events)
    type_counts = Counter(f"{source(x)}:{event_type(x)}" for x in all_events)
    high = [x for x in all_events if normalized_severity(x) >= 7]

    intel = IntelligenceStore(ctx.store)
    state_store = CaseStateStore(ctx.store)
    cases = [state_store.merge_case(x) or x for x in intel.list_cases(limit=500)]
    asset_cases = [x for x in cases if safe_str(x.get("target_value")) == asset or asset in safe_str(x.get("entity_key"))]

    # Operations cases are the current source of truth for the new S-XDR case center.
    ops_cases = _ops_case_rows_for_asset(asset)
    seen_case_ids = {safe_str(x.get("case_id") or x.get("id")) for x in asset_cases}
    for c in ops_cases:
        cid = safe_str(c.get("case_id") or c.get("id"))
        if cid and cid not in seen_case_ids:
            asset_cases.append(c)
            seen_case_ids.add(cid)

    actions = [action_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=500)]
    asset_actions = [x for x in actions if action_target(x) == asset]

    try:
        decisions = ResponseGovernanceStore().list(limit=500)
    except Exception:
        decisions = []
    asset_decisions = [x for x in decisions if safe_str(x.get("target_value")) == asset]

    # Operations alert rows are the modern grouped alert source used by the alert/case center.
    ops_alert_rows = _ops_alert_rows_for_asset(asset)

    def _row_count(row: Dict[str, Any]) -> int:
        try:
            return max(1, int(row.get("count") or row.get("event_count") or 1))
        except Exception:
            return 1

    ops_events_total = sum(_row_count(x) for x in ops_alert_rows)
    ops_wazuh_events = sum(_row_count(x) for x in ops_alert_rows if safe_str(x.get("source")).lower() == "wazuh")
    ops_suricata_events = sum(_row_count(x) for x in ops_alert_rows if safe_str(x.get("source")).lower() == "suricata")
    ops_high_or_critical = sum(
        _row_count(x)
        for x in ops_alert_rows
        if safe_int(x.get("risk_score")) >= 75 or safe_int(x.get("severity")) >= 7
    )

    timeline = []
    for ev in all_events_sorted[:80]:
        timeline.append({
            "type": "event",
            "time": pick_time(ev),
            "title": title(ev),
            "source": source(ev),
            "severity": normalized_severity(ev),
            "src_ip": src_ip(ev),
            "dst_ip": dst_ip(ev),
        })
    for case in asset_cases[:20]:
        timeline.append({"type": "case", "time": safe_str(case.get("updated_at") or case.get("opened_at")), "title": safe_str(case.get("title_ar"), "قضية"), "source": "case", "severity": safe_int(case.get("risk_score"))})
    for dec in asset_decisions[:20]:
        timeline.append({"type": "decision", "time": safe_str(dec.get("updated_at") or dec.get("created_at")), "title": safe_str(dec.get("action"), "قرار"), "source": "response", "severity": 0})
    timeline = sorted([x for x in timeline if x.get("time")], key=lambda x: safe_str(x.get("time")), reverse=True)[:80]

    payload = {
        "generated_at": now_iso(),
        "asset": asset,
        "identity": profile,
        "metrics": {
            "events": max(len(all_events), ops_events_total),
            "high_or_critical": max(len(high), ops_high_or_critical),
            "wazuh_events": max(int(source_counts.get("wazuh", 0)), ops_wazuh_events),
            "suricata_events": max(int(source_counts.get("suricata", 0)), ops_suricata_events),
            "cases": len(asset_cases),
            "actions": len(asset_actions),
            "decisions": len(asset_decisions),
        },
        "source_counts": dict(source_counts),
        "event_type_counts": dict(type_counts),
        "top_alerts": _merge_asset_alerts(group_events(all_events, asset_index, limit=15), ops_alert_rows, limit=15),
        "cases": asset_cases[:20],
        "actions": asset_actions[:20],
        "decisions": asset_decisions[:20],
        "timeline": timeline,
        "next_best_action_ar": (
            "راجع ربط الهوية للأصل قبل اتخاذ إجراءات تنفيذية." if profile.get("needs_review") else
            "راجع أعلى التنبيهات والقضية النشطة ثم قرر الاستجابة المناسبة."
        ),
    }
    return _asset_wb_cache_set(cache_key, payload, ttl=10)
