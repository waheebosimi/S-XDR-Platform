from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from app.cases.state_store import CaseStateStore
from app.detection.dictionary import detection_view
from app.identity.resolver import (
    build_asset_index,
    description,
    event_time_dt,
    event_type,
    identity_review,
    normalized_severity,
    pick_time,
    resolve_target,
    safe_int,
    safe_str,
    source,
    src_ip,
    dst_ip,
    title,
    raw_title,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.services import ServiceContext

router = APIRouter(prefix="/alerts", tags=["alerts-workbench"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def now() -> datetime:
    return datetime.now(timezone.utc)


def period_to_since(period: str) -> datetime:
    p = period.strip().lower()
    if p in {"1h", "hour"}:
        return now() - timedelta(hours=1)
    if p in {"7d", "week"}:
        return now() - timedelta(days=7)
    if p in {"30d", "month"}:
        return now() - timedelta(days=30)
    return now() - timedelta(days=1)


def in_period(event: Dict[str, Any], since: datetime) -> bool:
    dt = event_time_dt(event)
    if not dt:
        return True
    return dt >= since


def case_risk_score(item: Dict[str, Any]) -> int:
    score = safe_int(item.get("risk_score"), 0)
    if score:
        return score
    risk = safe_str(item.get("risk_level"), "").lower()
    return {"critical": 90, "high": 75, "medium": 50, "low": 25}.get(risk, 0)


def case_map_for_targets(cases: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for case in sorted(cases, key=case_risk_score, reverse=True):
        target = safe_str(case.get("target_value"), "")
        if target and target not in out:
            out[target] = case
    return out


def action_payload(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if isinstance(item, dict):
        return item
    return {}


def action_target(item: Dict[str, Any]) -> str:
    details = item.get("details") if isinstance(item.get("details"), dict) else {}
    return safe_str(item.get("target") or item.get("target_value") or details.get("target_value") or details.get("agent"), "")


def source_label(src: str) -> str:
    if src == "wazuh":
        return "Wazuh"
    if src == "suricata":
        return "Suricata"
    return src or "غير معروف"


def severity_label(score: int) -> str:
    if score >= 8:
        return "حرج"
    if score >= 6:
        return "مرتفع"
    if score >= 4:
        return "متوسط"
    return "منخفض"


def status_from(case: Optional[Dict[str, Any]], severity: int) -> str:
    if case:
        return "مرتبط بقضية"
    if severity >= 8:
        return "يحتاج مراجعة"
    return "جديد"


def event_to_child(event: Dict[str, Any], asset_index: Dict[str, Any]) -> Dict[str, Any]:
    src = source(event)
    et = event_type(event)
    view = detection_view(event, src, et)
    return {
        "title": view.get("display_title") or title(event),
        "title_raw": raw_title(event),
        "source": src,
        "source_label": source_label(src),
        "event_type": et,
        "target": resolve_target(event, asset_index),
        "severity": normalized_severity(event),
        "time": pick_time(event),
        "src_ip": src_ip(event),
        "dst_ip": dst_ip(event),
        "description": view.get("explanation_ar") or description(event),
        "category_ar": view.get("category_ar"),
    }


def group_events(events: List[Dict[str, Any]], asset_index: Dict[str, Any]) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for event in events:
        src = source(event)
        et = event_type(event)
        target = resolve_target(event, asset_index)
        view = detection_view(event, src, et)
        ttl = safe_str(view.get("display_title") or title(event), "حدث أمني")
        raw_ttl = raw_title(event)
        sev = normalized_severity(event)
        # Use translated title for user-facing grouping but keep source/event_type/severity/target separate.
        key = "::".join([target, ttl, src, et, str(sev)])
        dt = event_time_dt(event)
        ts = dt.isoformat() if dt else pick_time(event)
        if key not in groups:
            groups[key] = {
                "id": f"alert-{abs(hash(key)) % 999999999999}",
                "title": ttl,
                "title_raw": raw_ttl,
                "target": target,
                "source": src,
                "sources": [src],
                "source_label": source_label(src),
                "event_type": et,
                "severity": sev,
                "severity_label": severity_label(sev),
                "count": 0,
                "first_seen": ts,
                "last_seen": ts,
                "src_ips": set(),
                "dst_ips": set(),
                "children_sample": [],
                "children_count": 0,
                "detection": view,
                "category_ar": view.get("category_ar"),
                "evidence_type": view.get("evidence_type"),
            }
        g = groups[key]
        g["count"] += 1
        g["children_count"] += 1
        g["severity"] = max(int(g["severity"]), sev)
        g["severity_label"] = severity_label(int(g["severity"]))
        if src not in g["sources"]:
            g["sources"].append(src)
        if ts:
            if not g.get("first_seen") or ts < str(g.get("first_seen")):
                g["first_seen"] = ts
            if not g.get("last_seen") or ts > str(g.get("last_seen")):
                g["last_seen"] = ts
        sip = src_ip(event)
        dip = dst_ip(event)
        if sip:
            g["src_ips"].add(sip)
        if dip:
            g["dst_ips"].add(dip)
        if len(g["children_sample"]) < 8:
            g["children_sample"].append(event_to_child(event, asset_index))

    out: List[Dict[str, Any]] = []
    for g in groups.values():
        g["src_ips"] = sorted(g["src_ips"])
        g["dst_ips"] = sorted(g["dst_ips"])
        # Backward compatibility for older UI code; keep it short, not noisy.
        g["children"] = g["children_sample"]
        out.append(g)
    return out


def why_item(item: Dict[str, Any]) -> str:
    sev = safe_int(item.get("severity"), 0)
    count = safe_int(item.get("count"), 1)
    cls = safe_str(item.get("classification"), "")
    view = item.get("detection") if isinstance(item.get("detection"), dict) else {}
    parts: List[str] = []
    if sev >= 8:
        parts.append("الشدة عالية وتحتاج مراجعة عاجلة.")
    elif sev >= 6:
        parts.append("الشدة مرتفعة وتحتاج تحققًا من السياق.")
    if count >= 20:
        parts.append(f"تكرر الحدث {count} مرة ضمن النافذة الحالية.")
    elif count >= 5:
        parts.append(f"تكرر الحدث {count} مرات.")
    if cls == "hybrid":
        parts.append("نفس الأصل لديه أدلة من الجهاز والشبكة، وهذا يرفع ثقة الارتباط.")
    explanation = safe_str(view.get("explanation_ar"), "")
    if explanation:
        parts.append(explanation)
    return " ".join(parts) or "الحدث يحتاج مراجعة ضمن سياقه الزمني والأصل المرتبط به."


def recommendation_for(item: Dict[str, Any]) -> str:
    view = item.get("detection") if isinstance(item.get("detection"), dict) else {}
    if safe_str(view.get("recommended_action_ar"), ""):
        return safe_str(view.get("recommended_action_ar"))
    sev = safe_int(item.get("severity"), 0)
    cls = safe_str(item.get("classification"), "")
    if cls == "hybrid" and sev >= 7:
        return "افتح أو اربط قضية، ثم ضع الأصل تحت المراقبة قبل أي عزل كامل."
    if sev >= 8:
        return "راجع الأدلة وافتح قضية إذا لم تكن موجودة، ثم قيّم الحاجة للمراقبة أو العزل."
    if safe_int(item.get("count"), 0) >= 10:
        return "تحقق من سبب التكرار، واربطه بالقضية أو أضفه لقائمة المراقبة عند الحاجة."
    return "راجع الحدث وقارنه بالأحداث القريبة قبل التصعيد."


def enrich_hybrid(groups: List[Dict[str, Any]], cases_by_target: Dict[str, Dict[str, Any]], actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_target: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"wazuh": 0, "suricata": 0, "count": 0, "max_severity": 0})
    for g in groups:
        target = safe_str(g.get("target"), "unknown-target")
        src = safe_str(g.get("source"), "")
        by_target[target][src] = by_target[target].get(src, 0) + safe_int(g.get("count"), 0)
        by_target[target]["count"] += safe_int(g.get("count"), 0)
        by_target[target]["max_severity"] = max(safe_int(by_target[target].get("max_severity")), safe_int(g.get("severity")))

    action_counts = Counter(action_target(x) for x in actions if action_target(x))
    enriched: List[Dict[str, Any]] = []
    for g in groups:
        target = safe_str(g.get("target"), "unknown-target")
        ctx = by_target[target]
        is_hybrid = safe_int(ctx.get("wazuh")) > 0 and safe_int(ctx.get("suricata")) > 0
        case = cases_by_target.get(target)
        classification = "hybrid" if is_hybrid else ("network" if g.get("source") == "suricata" else "host")
        g["classification"] = classification
        g["hybrid_context"] = {
            "wazuh_events": safe_int(ctx.get("wazuh")),
            "suricata_events": safe_int(ctx.get("suricata")),
            "total_events_for_target": safe_int(ctx.get("count")),
            "max_severity_for_target": safe_int(ctx.get("max_severity")),
        }
        g["relationship_summary"] = (
            f"الأصل لديه {safe_int(ctx.get('wazuh'))} حدث من Wazuh و {safe_int(ctx.get('suricata'))} حدث من Suricata."
            if is_hybrid else
            ("دليل شبكي يحتاج ربطًا بسياق الجهاز." if classification == "network" else "دليل من الجهاز يحتاج مقارنة مع الشبكة والقضايا.")
        )
        g["case_id"] = case.get("id") if case else None
        g["case_title"] = case.get("title_ar") if case else None
        g["case_status"] = case.get("status") if case else None
        g["status"] = status_from(case, safe_int(g.get("severity")))
        g["actions_count"] = int(action_counts.get(target, 0))
        g["why_ar"] = why_item(g)
        g["recommendation_ar"] = recommendation_for(g)
        det = g.get("detection") if isinstance(g.get("detection"), dict) else {}
        g["mitre"] = det.get("mitre")
        # Priority is not only severity; use signal quality, repetition, hybrid, and case linkage.
        g["operational_priority"] = (
            safe_int(g.get("severity")) * 10
            + min(safe_int(g.get("count")), 50)
            + safe_int(det.get("priority_hint"))
            + (35 if is_hybrid else 0)
            + (20 if case else 0)
            + (10 if safe_int(g.get("actions_count")) else 0)
        )
        enriched.append(g)
    return enriched


@router.get("/workbench")
def alerts_workbench(
    period: str = Query("24h"),
    limit: int = Query(200, ge=1, le=500),
    min_severity: int = Query(0, ge=0, le=10),
    source_filter: str = Query("all"),
    q: str = Query(""),
    ctx: ServiceContext = Depends(get_ctx),
):
    since = period_to_since(period)
    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    all_events = [x for x in (wazuh_events + suricata_events) if in_period(x, since)]
    if source_filter in {"wazuh", "suricata"}:
        all_events = [x for x in all_events if source(x) == source_filter]
    if min_severity:
        all_events = [x for x in all_events if normalized_severity(x) >= min_severity]
    query = q.strip().lower()
    if query:
        def matches(event: Dict[str, Any]) -> bool:
            target = resolve_target(event, asset_index)
            blob = " ".join([target, title(event), raw_title(event), source(event), src_ip(event), dst_ip(event)]).lower()
            return query in blob
        all_events = [x for x in all_events if matches(x)]

    intel = IntelligenceStore(ctx.store)
    state_store = CaseStateStore(ctx.store)
    cases = [state_store.merge_case(x) or x for x in intel.list_cases(limit=500)]
    actions = [action_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=500)]
    cases_by_target = case_map_for_targets(cases)

    groups = enrich_hybrid(group_events(all_events, asset_index), cases_by_target, actions)
    groups.sort(key=lambda x: (safe_int(x.get("operational_priority")), safe_str(x.get("last_seen"), "")), reverse=True)
    items = groups[:limit]

    source_counts = Counter(source(x) for x in all_events)
    class_counts = Counter(safe_str(x.get("classification"), "unknown") for x in groups)
    target_counts = Counter(resolve_target(x, asset_index) for x in all_events)
    suricata_alerts = [x for x in all_events if source(x) == "suricata" and event_type(x) == "alert"]
    suricata_background = [x for x in all_events if source(x) == "suricata" and event_type(x) != "alert"]
    critical = [x for x in all_events if normalized_severity(x) >= 7]
    review = identity_review(all_events, asset_index, limit=20)

    return {
        "period": period,
        "generated_at": now().isoformat(),
        "total_events": len(all_events),
        "total_groups": len(groups),
        "returned": len(items),
        "summary": {
            "events": len(all_events),
            "groups": len(groups),
            "critical_or_high": len(critical),
            "wazuh_events": int(source_counts.get("wazuh", 0)),
            "suricata_events": int(source_counts.get("suricata", 0)),
            "suricata_security_alerts": len(suricata_alerts),
            "suricata_background_events": len(suricata_background),
            "host_groups": int(class_counts.get("host", 0)),
            "network_groups": int(class_counts.get("network", 0)),
            "hybrid_groups": int(class_counts.get("hybrid", 0)),
            "identity_review": safe_int(review.get("needs_review")),
        },
        "top_targets": [
            {"target": target, "events": count}
            for target, count in target_counts.most_common(10)
            if target not in {"unknown-target", "unknown-agent"}
        ],
        "identity": {
            "known_agents": len(asset_index.get("agent_to_ips") or {}),
            "known_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
            "agent_to_ips": asset_index.get("agent_to_ips") or {},
            "profiles": list((asset_index.get("asset_profiles") or {}).values()),
            "review": review,
        },
        "items": items,
        "data_quality": {
            "identity_resolved": True,
            "deduplicated": True,
            "grouping": "target + translated_detection + source + event_type + normalized_severity",
            "children_sampled": True,
            "dictionary_applied": True,
        },
    }
