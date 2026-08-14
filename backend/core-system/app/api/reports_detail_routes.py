from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.cases.state_store import CaseStateStore
from app.identity.resolver import (
    build_asset_index,
    event_time_dt,
    event_type,
    normalized_severity,
    pick_time,
    resolve_target,
    safe_str,
    source,
    title,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.response.governance_store import WatchlistStore
from app.services import ServiceContext

router = APIRouter(prefix="/reports", tags=["reports-detail"])


def get_ctx() -> ServiceContext:
    from app.main import get_context

    return get_context()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def as_payload(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        try:
            return item.model_dump()
        except Exception:
            pass
    if isinstance(item, dict):
        return item
    return {}


def safe_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def event_ts(ev: Dict[str, Any]) -> str:
    return safe_str(pick_time(ev), "")


def event_matches_asset(ev: Dict[str, Any], asset: str, asset_index: Dict[str, Any]) -> bool:
    target = resolve_target(ev, asset_index)
    if target == asset:
        return True

    # Fallbacks for partially-normalized events.
    for key in ("agent", "hostname", "target_value", "host"):
        if safe_str(ev.get(key), "") == asset:
            return True

    raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}
    raw_agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    if safe_str(raw_agent.get("name"), "") == asset:
        return True
    if safe_str(raw_agent.get("id"), "") == asset:
        return True
    if safe_str(raw_agent.get("ip"), "") == asset:
        return True

    return False


def action_matches_asset(action: Dict[str, Any], asset: str) -> bool:
    details = action.get("details") if isinstance(action.get("details"), dict) else {}
    candidates = [
        action.get("target"),
        action.get("target_value"),
        action.get("agent"),
        details.get("target"),
        details.get("target_value"),
        details.get("agent"),
    ]
    return any(safe_str(x, "") == asset for x in candidates)


def action_matches_case(action: Dict[str, Any], case_id: str) -> bool:
    details = action.get("details") if isinstance(action.get("details"), dict) else {}
    candidates = [action.get("case_id"), action.get("incident_id"), details.get("case_id"), details.get("incident_id")]
    return any(safe_str(x, "") == case_id for x in candidates)


def case_matches_asset(case: Dict[str, Any], asset: str) -> bool:
    if asset in safe_str(case.get("target_value") or case.get("entity_key"), ""):
        return True
    evidence = safe_list(case.get("evidence"))
    for item in evidence:
        if isinstance(item, dict) and asset in safe_str(item.get("target_value") or item.get("entity_key"), ""):
            return True
    return False


def summarize_events(events: List[Dict[str, Any]], asset_index: Dict[str, Any], limit: int = 20) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}

    for ev in events:
        ev_title = title(ev)
        ev_source = source(ev)
        ev_type = event_type(ev)
        ev_severity = normalized_severity(ev)
        ev_target = resolve_target(ev, asset_index)
        key = "::".join([ev_source, ev_type, ev_target, ev_title.strip().lower(), str(ev_severity)])
        ts = event_ts(ev)

        current = groups.get(key)
        if not current:
            groups[key] = {
                "title": ev_title,
                "asset": ev_target,
                "source": ev_source,
                "event_type": ev_type,
                "severity": ev_severity,
                "count": 1,
                "first_seen": ts,
                "last_seen": ts,
            }
        else:
            current["count"] += 1
            current["severity"] = max(int(current.get("severity") or 0), ev_severity)
            if ts and (not current.get("first_seen") or ts < str(current.get("first_seen"))):
                current["first_seen"] = ts
            if ts and (not current.get("last_seen") or ts > str(current.get("last_seen"))):
                current["last_seen"] = ts

    return sorted(groups.values(), key=lambda x: (int(x.get("severity") or 0), int(x.get("count") or 0), str(x.get("last_seen") or "")), reverse=True)[:limit]


def build_timeline(events: List[Dict[str, Any]], actions: List[Dict[str, Any]], limit: int = 100) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    for ev in events:
        items.append(
            {
                "type": "event",
                "title": title(ev),
                "time": event_ts(ev),
                "source": source(ev),
                "severity": normalized_severity(ev),
            }
        )

    for action in actions:
        items.append(
            {
                "type": "response",
                "title": safe_str(action.get("kind") or action.get("action") or action.get("action_type"), "إجراء استجابة"),
                "time": safe_str(action.get("created_at") or action.get("timestamp"), ""),
                "source": "response",
                "severity": 0,
                "result": safe_str(action.get("result") or action.get("status") or action.get("truth"), ""),
            }
        )

    return sorted(items, key=lambda x: safe_str(x.get("time"), ""), reverse=True)[:limit]


def case_report(case_id: str, ctx: ServiceContext) -> Dict[str, Any]:
    intel = IntelligenceStore(ctx.store)
    state = CaseStateStore(ctx.store)

    case_item = intel.get_case(case_id)
    if not case_item:
        for row in intel.list_cases(limit=500):
            if safe_str(row.get("id"), "") == case_id:
                case_item = row
                break

    if not case_item:
        raise HTTPException(status_code=404, detail="case not found")

    merged = state.merge_case(case_item) or case_item
    activities = state.list_activity(case_id, limit=200)
    actions = [as_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=500)]
    linked_actions = [x for x in actions if action_matches_case(x, case_id)]
    evidence = [x for x in safe_list(merged.get("evidence")) if isinstance(x, dict)]

    sources = sorted({safe_str(src, "") for ev in evidence for src in safe_list(ev.get("sources")) if safe_str(src, "")})

    evidence_timeline = [
        {
            "type": "evidence",
            "title": safe_str(ev.get("title_ar") or ev.get("rule") or ev.get("family"), "دليل"),
            "time": safe_str(ev.get("last_seen") or ev.get("first_seen"), ""),
            "source": ",".join(str(x) for x in safe_list(ev.get("sources"))),
            "severity": ev.get("max_severity"),
            "count": ev.get("count"),
        }
        for ev in evidence
    ]
    action_timeline = [
        {
            "type": "response",
            "title": safe_str(act.get("kind") or act.get("action") or act.get("action_type"), "إجراء استجابة"),
            "time": safe_str(act.get("created_at") or act.get("timestamp"), ""),
            "source": "response",
            "severity": 0,
            "count": 1,
        }
        for act in linked_actions
    ]
    timeline = sorted(evidence_timeline + action_timeline, key=lambda x: safe_str(x.get("time"), ""), reverse=True)[:150]

    target = safe_str(merged.get("target_value") or merged.get("entity_key"), "أصل غير محدد")
    risk = merged.get("risk_score") or merged.get("risk_level") or "-"

    return {
        "type": "case_report",
        "generated_at": now_iso(),
        "case": merged,
        "executive_summary": [
            f"القضية تستهدف {target} بدرجة خطر {risk}.",
            f"تحتوي القضية على {len(evidence)} أدلة و {len(linked_actions)} إجراءات استجابة مرتبطة.",
        ],
        "metrics": {
            "evidence": len(evidence),
            "actions": len(linked_actions),
            "activities": len(activities),
            "confidence": merged.get("confidence"),
            "risk_score": merged.get("risk_score"),
        },
        "sources": sources,
        "evidence": evidence[:100],
        "actions": linked_actions[:100],
        "activities": activities[:100],
        "timeline": timeline,
        "recommendation_ar": "استكمال مراجعة الأدلة وربط أي إجراء استجابة بالقضية قبل الإغلاق.",
    }


@router.get("/case/{case_id}")
def get_case_report(case_id: str, ctx: ServiceContext = Depends(get_ctx)):
    return case_report(case_id, ctx)


@router.get("/asset/{agent}")
def get_asset_report(agent: str, ctx: ServiceContext = Depends(get_ctx)):
    wazuh = [x for x in (ctx.store.get_latest("wazuh") or []) if isinstance(x, dict)]
    suricata = [x for x in (ctx.store.get_latest("suricata") or []) if isinstance(x, dict)]
    asset_index = build_asset_index(wazuh, suricata)
    all_events = wazuh + suricata

    related_events = [ev for ev in all_events if event_matches_asset(ev, agent, asset_index)]

    intel = IntelligenceStore(ctx.store)
    state = CaseStateStore(ctx.store)
    cases = []
    for row in intel.list_cases(limit=500):
        merged = state.merge_case(row) or row
        if case_matches_asset(merged, agent):
            cases.append(merged)

    actions = [as_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=500)]
    related_actions = [x for x in actions if action_matches_asset(x, agent)]

    watch_items = []
    for item in WatchlistStore(ctx.store).list(include_legacy=True):
        if not isinstance(item, dict):
            continue
        if item.get("target_type") == "agent" and item.get("target_value") == agent and item.get("status") == "active":
            watch_items.append(item)

    severity_counter = Counter(str(normalized_severity(ev)) for ev in related_events)
    source_counter = Counter(source(ev) for ev in related_events)
    event_type_counter = Counter(f"{source(ev)}:{event_type(ev)}" for ev in related_events)
    top_events = summarize_events(related_events, asset_index, limit=20)
    timeline = build_timeline(related_events, related_actions, limit=120)
    high_or_critical = sum(1 for ev in related_events if normalized_severity(ev) >= 7)

    last_seen = ""
    for ev in related_events:
        ts = event_ts(ev)
        if ts and ts > last_seen:
            last_seen = ts

    summary = [
        f"تم العثور على {len(related_events)} حدث مرتبط بالأصل {agent}.",
        f"يوجد {len(cases)} قضية و {len(related_actions)} إجراء استجابة و {len(watch_items)} إدخال مراقبة مرتبط بالأصل.",
    ]
    if high_or_critical:
        summary.append(f"يوجد {high_or_critical} حدث عالي الخطورة أو حرج مرتبط بهذا الأصل.")
    if watch_items:
        summary.append("الأصل موجود في قائمة المراقبة، ويجب مراجعة سبب المراقبة ومدة بقائه فيها.")

    return {
        "type": "asset_report",
        "generated_at": now_iso(),
        "asset": agent,
        "last_seen": last_seen or None,
        "executive_summary": summary,
        "metrics": {
            "events": len(related_events),
            "cases": len(cases),
            "actions": len(related_actions),
            "watchlist": len(watch_items),
            "critical_or_high": high_or_critical,
            "wazuh_events": int(source_counter.get("wazuh", 0)),
            "suricata_events": int(source_counter.get("suricata", 0)),
        },
        "source_counts": dict(source_counter),
        "event_type_counts": dict(event_type_counter),
        "severity_counts": dict(severity_counter),
        "identity": {
            "known_ips": (asset_index.get("agent_to_ips") or {}).get(agent, []),
            "resolver_known_agents": len(asset_index.get("agent_to_ips") or {}),
            "resolver_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
        },
        "top_events": top_events,
        "cases": cases[:30],
        "actions": related_actions[:100],
        "watchlist": watch_items,
        "timeline": timeline,
        "recommendation_ar": "راجع أعلى الأحداث تكرارًا، ثم قرر إبقاء الأصل تحت المراقبة أو فتح/تحديث قضية مرتبطة.",
    }


@router.get("/entity")
def get_entity_report(
    type: str = Query("agent"),
    value: str = Query(...),
    ctx: ServiceContext = Depends(get_ctx),
):
    if type in {"agent", "asset"}:
        return get_asset_report(value, ctx)

    from app.api.hunt_routes import hunt_search

    return {
        "type": "entity_report",
        "generated_at": now_iso(),
        "entity": {"type": type, "value": value},
        "hunt": hunt_search(q=value, limit=50, include_raw=False, ctx=ctx),
    }
