from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from app.cases.state_store import CaseStateStore
from app.identity.resolver import (
    build_asset_index,
    event_time_dt,
    event_type,
    normalized_severity,
    resolve_target,
    safe_int,
    safe_str,
    source,
    src_ip,
    dst_ip,
    title,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.services import ServiceContext

router = APIRouter(prefix="/reports", tags=["reports"])


def get_ctx() -> ServiceContext:
    from app.main import get_context

    return get_context()


def now() -> datetime:
    return datetime.now(timezone.utc)


def period_to_since(period: str) -> datetime:
    p = period.strip().lower()
    if p in {"1h", "hour"}:
        return now() - timedelta(hours=1)
    if p in {"7d", "week", "weekly"}:
        return now() - timedelta(days=7)
    if p in {"30d", "month", "monthly"}:
        return now() - timedelta(days=30)
    return now() - timedelta(days=1)


def in_period(item: Dict[str, Any], since: datetime) -> bool:
    dt = event_time_dt(item)
    if not dt:
        return True
    return dt >= since


def action_payload(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if isinstance(item, dict):
        return item
    return {}


def action_failed(item: Dict[str, Any]) -> bool:
    return safe_str(item.get("result") or item.get("status") or item.get("truth"), "").lower() in {"failed", "error", "denied", "false"}


def case_risk_score(item: Dict[str, Any]) -> int:
    score = safe_int(item.get("risk_score"), 0)
    if score:
        return score
    risk = safe_str(item.get("risk_level"), "").lower()
    return {"critical": 90, "high": 75, "medium": 50, "low": 25}.get(risk, 0)


def dedup_top_events(events: List[Dict[str, Any]], asset_index: Dict[str, Any], limit: int = 20) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for event in events:
        target = resolve_target(event, asset_index)
        src = source(event)
        et = event_type(event)
        ttl = title(event)
        sev = normalized_severity(event)
        key = "::".join([src, et, target, ttl, str(sev)])
        dt = event_time_dt(event)
        ts = dt.isoformat() if dt else ""
        if key not in groups:
            groups[key] = {
                "title": ttl,
                "asset": target,
                "source": src,
                "event_type": et,
                "severity": sev,
                "count": 1,
                "first_seen": ts or None,
                "last_seen": ts or None,
            }
        else:
            current = groups[key]
            current["count"] += 1
            current["severity"] = max(safe_int(current.get("severity")), sev)
            if ts:
                if not current.get("first_seen") or ts < str(current.get("first_seen")):
                    current["first_seen"] = ts
                if not current.get("last_seen") or ts > str(current.get("last_seen")):
                    current["last_seen"] = ts
    return sorted(groups.values(), key=lambda x: (safe_int(x.get("severity")), safe_int(x.get("count")), safe_str(x.get("last_seen"), "")), reverse=True)[:limit]


def top_external_entities(events: List[Dict[str, Any]], asset_index: Dict[str, Any]) -> List[Dict[str, Any]]:
    ip_to_agent = asset_index.get("ip_to_agent") or {}
    counts: Counter[str] = Counter()
    for event in events:
        for ip in (src_ip(event), dst_ip(event)):
            if ip and ip not in ip_to_agent and not ip.startswith("127."):
                counts[ip] += 1
    return [{"ip": ip, "events": count} for ip, count in counts.most_common(10)]


@router.get("/summary")
def summary_report(period: str = Query("24h"), ctx: ServiceContext = Depends(get_ctx)):
    since = period_to_since(period)
    intel = IntelligenceStore(ctx.store)
    state_store = CaseStateStore(ctx.store)

    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    events = [x for x in (wazuh_events + suricata_events) if in_period(x, since)]
    cases = [state_store.merge_case(x) or x for x in intel.list_cases(limit=500)]
    actions = [action_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=500)]

    source_counts = Counter(source(x) for x in events)
    event_type_counts = Counter(f"{source(x)}:{event_type(x)}" for x in events)
    severity_counts = Counter(str(normalized_severity(x)) for x in events)
    target_counts = Counter(resolve_target(x, asset_index) for x in events)

    known_agents = set((asset_index.get("agent_to_ips") or {}).keys())
    protected_assets = Counter({k: v for k, v in target_counts.items() if k in known_agents or not k.replace(".", "").isdigit()})

    critical_events = [x for x in events if normalized_severity(x) >= 7]
    open_cases = [x for x in cases if safe_str(x.get("status"), "open") in {"open", "in_review"}]
    failed_actions = [x for x in actions if action_failed(x)]
    suricata_security_alerts = [x for x in events if source(x) == "suricata" and event_type(x) == "alert"]
    suricata_background = [x for x in events if source(x) == "suricata" and event_type(x) != "alert"]

    executive_summary: List[str] = []
    if critical_events:
        executive_summary.append(f"تم رصد {len(critical_events)} حدث عالي الخطورة بعد توحيد مقياس الشدة.")
    if open_cases:
        executive_summary.append(f"توجد {len(open_cases)} قضية نشطة تتطلب متابعة.")
    if suricata_security_alerts:
        executive_summary.append(f"Suricata قدم {len(suricata_security_alerts)} تنبيهًا أمنيًا، وتم فصلها عن {len(suricata_background)} حدث شبكي خلفي.")
    elif suricata_background:
        executive_summary.append("Suricata يستقبل حركة شبكة، لكن لا توجد تنبيهات IDS أمنية واضحة ضمن النافذة الحالية.")
    if failed_actions:
        executive_summary.append(f"هناك {len(failed_actions)} إجراء استجابة لم يكتمل بنجاح.")
    if not executive_summary:
        executive_summary.append("الوضع العام مستقر ضمن البيانات المتاحة، مع استمرار مراقبة مصادر التغذية.")

    top_events = dedup_top_events(events, asset_index, limit=20)
    top_cases = [
        {
            "id": x.get("id"),
            "title": safe_str(x.get("title_ar") or x.get("title"), "قضية أمنية"),
            "target": safe_str(x.get("target_value"), "-"),
            "status": safe_str(x.get("status"), "open"),
            "risk_score": case_risk_score(x),
            "updated_at": safe_str(x.get("updated_at") or x.get("opened_at"), ""),
        }
        for x in sorted(cases, key=case_risk_score, reverse=True)[:10]
    ]

    return {
        "period": period,
        "generated_at": now().isoformat(),
        "executive_summary": executive_summary,
        "metrics": {
            "events": len(events),
            "critical_events": len(critical_events),
            "cases": len(cases),
            "open_cases": len(open_cases),
            "actions": len(actions),
            "failed_actions": len(failed_actions),
            "wazuh_events": int(source_counts.get("wazuh", 0)),
            "suricata_events": int(source_counts.get("suricata", 0)),
            "suricata_security_alerts": len(suricata_security_alerts),
            "suricata_background_events": len(suricata_background),
        },
        "source_counts": dict(source_counts),
        "event_type_counts": dict(event_type_counts),
        "severity_counts": dict(severity_counts),
        "top_assets": [
            {"asset": asset, "events": count}
            for asset, count in protected_assets.most_common(10)
            if asset not in {"unknown-target", "unknown-agent"}
        ],
        "top_external_entities": top_external_entities(events, asset_index),
        "top_events": top_events,
        "top_cases": top_cases,
        "data_quality": {
            "deduplicated_top_events": True,
            "top_events_grouping": "source + event_type + resolved_asset + title + normalized_severity",
            "severity_normalized": True,
            "identity_applied": True,
            "asset_identity": {
                "known_agents": len(asset_index.get("agent_to_ips") or {}),
                "known_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
                "agent_to_ips": asset_index.get("agent_to_ips") or {},
            },
            "notes": [
                "أحداث Suricata من نوع dns/http/tls/flow لا تعني دائمًا إنذارًا أمنيًا.",
                "التقارير تعرض top_events بعد التجميع حتى لا يتكرر نفس الحدث عدة مرات.",
                "يتم تطبيق Identity Resolver حتى تظهر عناوين الشبكة المعروفة تحت اسم الأصل بدل IP منفصل.",
            ],
        },
    }
