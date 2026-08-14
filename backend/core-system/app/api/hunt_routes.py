from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Query

from app.cases.state_store import CaseStateStore
from app.identity.resolver import (
    build_asset_index,
    event_fingerprint,
    event_result,
    event_time_dt,
    lower_blob,
    normalized_severity,
    safe_int,
    safe_str,
    source,
    title,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.services import ServiceContext

router = APIRouter(prefix="/hunt", tags=["hunt"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_id(prefix: str, text: str) -> str:
    return f"{prefix}-{hashlib.sha1(text.encode('utf-8', errors='ignore')).hexdigest()[:16]}"


def action_payload(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if isinstance(item, dict):
        return item
    return {}


def case_result(item: Dict[str, Any], idx: int, state_store: CaseStateStore) -> Dict[str, Any]:
    merged = state_store.merge_case(item) or item
    case_id = safe_str(merged.get("id"), f"case-{idx}")
    target = safe_str(merged.get("target_value") or merged.get("entity_key"), "unknown-target")
    risk = safe_int(merged.get("risk_score"), 0)
    if not risk:
        risk_level = safe_str(merged.get("risk_level"), "").lower()
        risk = {"critical": 90, "high": 75, "medium": 50, "low": 25}.get(risk_level, 0)
    clean_target = target.replace("agent:", "")
    return {
        "id": f"case-{case_id}",
        "type": "case",
        "title": safe_str(merged.get("title_ar") or merged.get("title"), "قضية أمنية"),
        "subtitle": f"{clean_target} · {safe_str(merged.get('status'), 'open')}",
        "body": safe_str(merged.get("summary_ar") or merged.get("summary"), ""),
        "time": safe_str(merged.get("updated_at") or merged.get("opened_at"), ""),
        "severity": risk,
        "source": "case_engine",
        "target": clean_target,
        "count": 1,
        "entities": {
            "case_id": case_id,
            "target": clean_target,
            "families": merged.get("families") or [],
            "sources": merged.get("sources") or [],
        },
        "raw": merged,
    }


def action_result(item: Any, idx: int) -> Dict[str, Any]:
    payload = action_payload(item)
    kind = safe_str(payload.get("kind") or payload.get("action") or payload.get("action_type"), "response_action")
    target = safe_str(payload.get("target") or payload.get("target_value"), "unknown-target")
    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    return {
        "id": f"action-{safe_str(payload.get('id'), str(idx))}",
        "type": "action",
        "title": kind,
        "subtitle": f"{target} · {safe_str(payload.get('result') or payload.get('status') or payload.get('truth'), '-')}",
        "body": safe_str(payload.get("reason") or payload.get("rationale_ar"), ""),
        "time": safe_str(payload.get("created_at") or payload.get("timestamp"), ""),
        "severity": 0,
        "source": "response",
        "target": target,
        "count": 1,
        "entities": {
            "target": target,
            "target_type": payload.get("target_type"),
            "case_id": details.get("case_id") or payload.get("case_id"),
            "action": kind,
        },
        "raw": payload,
    }


def result_blob(result: Dict[str, Any]) -> str:
    return lower_blob({
        "title": result.get("title"),
        "subtitle": result.get("subtitle"),
        "body": result.get("body"),
        "source": result.get("source"),
        "target": result.get("target"),
        "entities": result.get("entities"),
        "raw": result.get("raw"),
    })


def relevance(result: Dict[str, Any], query: str) -> int:
    if not query:
        return safe_int(result.get("severity"), 0) + min(safe_int(result.get("count"), 1), 20)
    q = query.lower()
    score = 0
    title_text = safe_str(result.get("title"), "").lower()
    target = safe_str(result.get("target"), "").lower()
    source_text = safe_str(result.get("source"), "").lower()
    subtitle = safe_str(result.get("subtitle"), "").lower()
    if target == q:
        score += 140
    if q in target:
        score += 80
    if q in title_text:
        score += 45
    if q in subtitle:
        score += 30
    if q in source_text:
        score += 15
    if q in result_blob(result):
        score += 10
    score += min(safe_int(result.get("severity"), 0), 10)
    score += min(safe_int(result.get("count"), 1), 10)
    if result.get("type") == "case":
        score += 18
    if result.get("type") == "alert":
        score += 6
    return score


def matches(result: Dict[str, Any], query: str) -> bool:
    if not query:
        return True
    return query in result_blob(result)


def entity_key(entity_type: str, value: Any) -> Optional[str]:
    text = safe_str(value, "")
    if not text or text in {"unknown-agent", "unknown-target"}:
        return None
    return f"{entity_type}:{text}"


def add_entity(out: Dict[str, Dict[str, Any]], entity_type: str, value: Any, label: Optional[str] = None) -> None:
    key = entity_key(entity_type, value)
    if not key:
        return
    if key not in out:
        out[key] = {"id": key, "type": entity_type, "value": safe_str(value), "label": label or safe_str(value), "count": 0}
    out[key]["count"] += 1


def build_entities(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    entities: Dict[str, Dict[str, Any]] = {}
    for result in results:
        ent = result.get("entities") if isinstance(result.get("entities"), dict) else {}
        add_entity(entities, "agent", ent.get("agent") or ent.get("target") or result.get("target"), "أصل")
        add_entity(entities, "ip", ent.get("src_ip"), "مصدر IP")
        add_entity(entities, "ip", ent.get("dst_ip"), "وجهة IP")
        add_entity(entities, "case", ent.get("case_id"), "قضية")
        add_entity(entities, "action", ent.get("action"), "إجراء")
        for src in ent.get("sources") or []:
            add_entity(entities, "source", src, "مصدر")
    return sorted(entities.values(), key=lambda x: int(x.get("count", 0)), reverse=True)[:60]


def build_relationships(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for result in results:
        target = safe_str(result.get("target"), "unknown-target")
        if target == "unknown-target":
            continue
        item = grouped.setdefault(target, {"target": target, "alerts": 0, "cases": 0, "actions": 0, "sources": set(), "max_severity": 0, "events": 0})
        rtype = result.get("type")
        count = safe_int(result.get("count"), 1)
        if rtype == "alert":
            item["alerts"] += count
            item["events"] += count
        elif rtype == "case":
            item["cases"] += 1
        elif rtype == "action":
            item["actions"] += 1
        item["sources"].add(safe_str(result.get("source"), "unknown"))
        item["max_severity"] = max(int(item["max_severity"]), safe_int(result.get("severity"), 0))
    out = []
    for item in grouped.values():
        item["sources"] = sorted(item["sources"])
        out.append(item)
    return sorted(out, key=lambda x: (int(x.get("cases", 0)), int(x.get("alerts", 0)), int(x.get("max_severity", 0))), reverse=True)[:30]


def strip_raw(result: Dict[str, Any], include_raw: bool) -> Dict[str, Any]:
    if include_raw:
        return result
    clean = dict(result)
    clean.pop("raw", None)
    return clean


def summarize_event_groups(events: List[Dict[str, Any]], asset_index: Dict[str, Any]) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for idx, event in enumerate(events):
        fp = event_fingerprint(event, asset_index, minute_bucket=False)
        key = stable_id("event", fp)
        base = event_result(event, idx, asset_index)
        dt = event_time_dt(event)
        ts = dt.isoformat() if dt else safe_str(base.get("time"), "")
        if key not in groups:
            base["id"] = key
            base["count"] = 1
            base["first_seen"] = ts
            base["last_seen"] = ts
            base["entities"] = base.get("entities") if isinstance(base.get("entities"), dict) else {}
            base["entities"]["fingerprint"] = fp
            groups[key] = base
        else:
            current = groups[key]
            current["count"] = safe_int(current.get("count"), 1) + 1
            current["severity"] = max(safe_int(current.get("severity"), 0), normalized_severity(event))
            if ts:
                if not current.get("first_seen") or ts < safe_str(current.get("first_seen"), ""):
                    current["first_seen"] = ts
                if not current.get("last_seen") or ts > safe_str(current.get("last_seen"), ""):
                    current["last_seen"] = ts
                    current["time"] = ts
    return list(groups.values())


def result_type_allowed(result: Dict[str, Any], type_filter: str) -> bool:
    tf = type_filter.strip().lower()
    if tf in {"", "all", "*"}:
        return True
    if tf in {"alerts", "alert"}:
        return result.get("type") == "alert"
    if tf in {"cases", "case"}:
        return result.get("type") == "case"
    if tf in {"actions", "action", "response"}:
        return result.get("type") == "action"
    return True


@router.get("/search")
def hunt_search(
    q: str = Query("", description="Search text: agent, ip, rule, case id, action, etc."),
    limit: int = Query(80, ge=1, le=300),
    type: str = Query("all", description="all | alerts | cases | actions"),
    include_raw: bool = Query(False, description="Include raw payloads. Off by default for fast UI."),
    dedup: bool = Query(True, description="Group repeated events by source/title/asset/severity."),
    ctx: ServiceContext = Depends(get_ctx),
):
    query = q.strip().lower()
    intel = IntelligenceStore(ctx.store)
    state_store = CaseStateStore(ctx.store)
    actions_store = ResponseActionsStore(ctx.store)

    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    cases = intel.list_cases(limit=500)
    actions = actions_store.list(limit=500)

    raw_events = (wazuh_events + suricata_events)[:3000]
    event_candidates = summarize_event_groups(raw_events, asset_index) if dedup else [event_result(e, i, asset_index) for i, e in enumerate(raw_events)]

    candidates: List[Dict[str, Any]] = []
    candidates.extend(event_candidates)
    for idx, case in enumerate(cases):
        candidates.append(case_result(case, idx, state_store))
    for idx, action in enumerate(actions):
        candidates.append(action_result(action, idx))

    matched: List[Tuple[int, Dict[str, Any]]] = []
    for result in candidates:
        if result_type_allowed(result, type) and matches(result, query):
            matched.append((relevance(result, query), result))

    matched.sort(key=lambda x: (x[0], safe_str(x[1].get("time") or x[1].get("last_seen"), "")), reverse=True)
    selected = [x[1] for x in matched[:limit]]
    results = [strip_raw(x, include_raw) for x in selected]
    entities = build_entities(selected)
    relationships = build_relationships(selected)
    timeline = sorted([strip_raw(x, include_raw) for x in selected if x.get("time")], key=lambda x: safe_str(x.get("time"), ""), reverse=True)[:40]

    source_counts = Counter(safe_str(x.get("source"), "unknown") for _, x in matched)
    type_counts = Counter(safe_str(x.get("type"), "unknown") for _, x in matched)
    target_counts = Counter(safe_str(x.get("target"), "unknown-target") for _, x in matched)

    return {
        "query": q,
        "generated_at": now_iso(),
        "total": len(matched),
        "returned": len(results),
        "deduplicated": dedup,
        "include_raw": include_raw,
        "results": results,
        "entities": entities,
        "relationships": relationships,
        "timeline": timeline,
        "counts": {
            "alerts": int(type_counts.get("alert", 0)),
            "cases": int(type_counts.get("case", 0)),
            "actions": int(type_counts.get("action", 0)),
        },
        "facets": {
            "sources": dict(source_counts.most_common(10)),
            "types": dict(type_counts),
            "targets": {k: v for k, v in target_counts.most_common(10) if k != "unknown-target"},
        },
        "sources": {
            "wazuh_cached": len(wazuh_events),
            "suricata_cached": len(suricata_events),
            "event_groups": len(event_candidates),
            "cases_cached": len(cases),
            "actions_cached": len(actions),
        },
        "asset_identity": {
            "known_agents": len(asset_index.get("agent_to_ips") or {}),
            "known_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
        },
    }
