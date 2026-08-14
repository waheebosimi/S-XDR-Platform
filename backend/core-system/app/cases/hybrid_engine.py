from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.cases.state_store import CaseStateStore
from app.detection.dictionary import detection_view
from app.identity.resolver import (
    build_asset_index,
    description,
    dst_ip,
    event_time_dt,
    event_type,
    normalized_severity,
    pick_time,
    resolve_target,
    safe_int,
    safe_str,
    source,
    src_ip,
    title,
)
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.response.governance_store import ResponseGovernanceStore, WatchlistStore
from app.services import ServiceContext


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


def to_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def case_id_value(case: Dict[str, Any]) -> str:
    return safe_str(case.get("id") or case.get("case_id"), "")


def case_target(case: Dict[str, Any]) -> str:
    target = safe_str(case.get("target_value"), "")
    if target:
        return target
    entity = safe_str(case.get("entity_key"), "")
    if ":" in entity:
        return entity.split(":", 1)[1]
    return entity


def case_time(case: Dict[str, Any]) -> str:
    return safe_str(case.get("updated_at") or case.get("opened_at") or case.get("created_at"), "")


def case_matches_asset(case: Dict[str, Any], asset: str) -> bool:
    if not asset:
        return False
    if case_target(case) == asset:
        return True
    blob = " ".join([
        safe_str(case.get("target_value")),
        safe_str(case.get("entity_key")),
        safe_str(case.get("title_ar")),
        safe_str(case.get("summary_ar")),
    ])
    if asset in blob:
        return True
    for ev in safe_list(case.get("evidence")):
        if isinstance(ev, dict) and asset in " ".join([safe_str(ev.get("target_value")), safe_str(ev.get("entity_key")), safe_str(ev.get("rule"))]):
            return True
    return False


def action_target(action: Dict[str, Any]) -> str:
    details = action.get("details") if isinstance(action.get("details"), dict) else {}
    return safe_str(
        action.get("target_value")
        or action.get("target")
        or action.get("agent")
        or details.get("target_value")
        or details.get("target")
        or details.get("agent"),
        "",
    )


def action_case_id(action: Dict[str, Any]) -> str:
    details = action.get("details") if isinstance(action.get("details"), dict) else {}
    return safe_str(action.get("case_id") or action.get("incident_id") or details.get("case_id") or details.get("incident_id"), "")


def decision_matches_case_or_asset(dec: Dict[str, Any], case_id: str, asset: str) -> bool:
    if case_id and safe_str(dec.get("case_id"), "") == case_id:
        return True
    if asset and safe_str(dec.get("target_value"), "") == asset:
        return True
    return False


def action_matches_case_or_asset(action: Dict[str, Any], case_id: str, asset: str) -> bool:
    if case_id and action_case_id(action) == case_id:
        return True
    if asset and action_target(action) == asset:
        return True
    return False


def load_runtime(ctx: ServiceContext) -> Dict[str, Any]:
    wazuh = [x for x in (ctx.store.get_latest("wazuh") or []) if isinstance(x, dict)]
    suricata = [x for x in (ctx.store.get_latest("suricata") or []) if isinstance(x, dict)]
    asset_index = build_asset_index(wazuh, suricata)
    all_events = wazuh + suricata
    return {"wazuh": wazuh, "suricata": suricata, "events": all_events, "asset_index": asset_index}


def relevant_events_for_asset(events: List[Dict[str, Any]], asset: str, asset_index: Dict[str, Any], case: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if not asset:
        return []
    direct = [ev for ev in events if resolve_target(ev, asset_index) == asset]
    if case:
        # Keep a wider window around the case if timestamps exist; this catches network evidence that arrived before identity was completed.
        cdt = to_dt(case_time(case))
        if cdt:
            start = cdt - timedelta(hours=12)
            end = cdt + timedelta(hours=12)
            for ev in events:
                if ev in direct:
                    continue
                edt = event_time_dt(ev)
                if edt and start <= edt <= end and resolve_target(ev, asset_index) == asset:
                    direct.append(ev)
    return direct


def group_events(events: List[Dict[str, Any]], asset_index: Dict[str, Any], sample_limit: int = 6) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        src = source(ev)
        ev_type = event_type(ev)
        target = resolve_target(ev, asset_index)
        sev = normalized_severity(ev)
        det = detection_view(ev, src, ev_type)
        display_title = safe_str(det.get("display_title") or title(ev), "حدث أمني")
        key = "::".join([src, ev_type, target, display_title.lower(), str(sev)])
        ts = pick_time(ev)
        if key not in groups:
            groups[key] = {
                "id": f"evidence-{abs(hash(key)) % 1000000000000}",
                "title": display_title,
                "raw_title": safe_str(det.get("raw_title") or ev.get("rule") or ev.get("alert"), ""),
                "category_ar": safe_str(det.get("category_ar"), ""),
                "explanation_ar": safe_str(det.get("explanation_ar") or description(ev), ""),
                "recommended_action_ar": safe_str(det.get("recommended_action_ar"), ""),
                "evidence_type": safe_str(det.get("evidence_type") or ("network" if src == "suricata" else "host"), ""),
                "source": src,
                "event_type": ev_type,
                "asset": target,
                "severity": sev,
                "count": 0,
                "first_seen": ts,
                "last_seen": ts,
                "src_ips": set(),
                "dst_ips": set(),
                "samples": [],
            }
        row = groups[key]
        row["count"] += 1
        row["severity"] = max(safe_int(row.get("severity")), sev)
        if ts:
            if not row.get("first_seen") or ts < safe_str(row.get("first_seen")):
                row["first_seen"] = ts
            if not row.get("last_seen") or ts > safe_str(row.get("last_seen")):
                row["last_seen"] = ts
        if src_ip(ev):
            row["src_ips"].add(src_ip(ev))
        if dst_ip(ev):
            row["dst_ips"].add(dst_ip(ev))
        if len(row["samples"]) < sample_limit:
            row["samples"].append({
                "time": ts,
                "source": src,
                "event_type": ev_type,
                "title": display_title,
                "severity": sev,
                "src_ip": src_ip(ev),
                "dst_ip": dst_ip(ev),
                "description": safe_str(det.get("explanation_ar") or description(ev), ""),
            })
    out: List[Dict[str, Any]] = []
    for row in groups.values():
        row["src_ips"] = sorted(row["src_ips"])
        row["dst_ips"] = sorted(row["dst_ips"])
        out.append(row)
    return sorted(out, key=lambda x: (safe_int(x.get("severity")), safe_int(x.get("count")), safe_str(x.get("last_seen"))), reverse=True)


def build_hybrid_links(host_groups: List[Dict[str, Any]], network_groups: List[Dict[str, Any]], max_links: int = 25) -> List[Dict[str, Any]]:
    links: List[Dict[str, Any]] = []
    for host in host_groups[:10]:
        h_last = to_dt(host.get("last_seen")) or to_dt(host.get("first_seen"))
        for net in network_groups[:10]:
            n_last = to_dt(net.get("last_seen")) or to_dt(net.get("first_seen"))
            minutes = None
            if h_last and n_last:
                minutes = abs(int((h_last - n_last).total_seconds() // 60))
            score = 30
            if minutes is not None:
                if minutes <= 15:
                    score += 45
                elif minutes <= 60:
                    score += 30
                elif minutes <= 360:
                    score += 15
            score += min(15, safe_int(host.get("severity")) + safe_int(net.get("severity")))
            links.append({
                "host_evidence_id": host.get("id"),
                "network_evidence_id": net.get("id"),
                "host_title": host.get("title"),
                "network_title": net.get("title"),
                "time_distance_minutes": minutes,
                "confidence": min(score, 100),
                "reason_ar": "دليل جهاز ودليل شبكة مرتبطان بنفس الأصل ضمن نافذة زمنية متقاربة." if minutes is not None else "دليل جهاز ودليل شبكة مرتبطان بنفس الأصل.",
            })
    return sorted(links, key=lambda x: safe_int(x.get("confidence")), reverse=True)[:max_links]


def build_timeline(case: Dict[str, Any], host_groups: List[Dict[str, Any]], network_groups: List[Dict[str, Any]], decisions: List[Dict[str, Any]], actions: List[Dict[str, Any]], limit: int = 160) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if case.get("opened_at"):
        items.append({"type": "case", "time": case.get("opened_at"), "title": "فتح القضية", "source": "case", "severity": case.get("risk_score")})
    for row in host_groups:
        items.append({"type": "host_evidence", "time": row.get("last_seen") or row.get("first_seen"), "title": row.get("title"), "source": row.get("source"), "severity": row.get("severity"), "count": row.get("count")})
    for row in network_groups:
        items.append({"type": "network_evidence", "time": row.get("last_seen") or row.get("first_seen"), "title": row.get("title"), "source": row.get("source"), "severity": row.get("severity"), "count": row.get("count")})
    for dec in decisions:
        items.append({"type": "decision", "time": dec.get("updated_at") or dec.get("created_at"), "title": dec.get("action") or "قرار استجابة", "source": "response", "severity": 0, "status": dec.get("status")})
    for act in actions:
        items.append({"type": "response", "time": act.get("executed_at") or act.get("created_at") or act.get("timestamp"), "title": act.get("action") or act.get("action_type") or act.get("kind") or "إجراء استجابة", "source": "response", "severity": 0, "status": act.get("status") or act.get("result")})
    return sorted([x for x in items if x.get("time")], key=lambda x: safe_str(x.get("time")), reverse=True)[:limit]


def readiness(host_groups: List[Dict[str, Any]], network_groups: List[Dict[str, Any]], decisions: List[Dict[str, Any]], actions: List[Dict[str, Any]], identity_profile: Dict[str, Any]) -> Dict[str, Any]:
    score = 20
    missing: List[str] = []
    if host_groups:
        score += 20
    else:
        missing.append("لا توجد أدلة جهاز كافية.")
    if network_groups:
        score += 25
    else:
        missing.append("لا توجد أدلة شبكة مرتبطة بالقضية.")
    if not identity_profile.get("needs_review") and identity_profile.get("confidence", 0) >= 70:
        score += 15
    else:
        missing.append("هوية الأصل تحتاج مراجعة أو تعزيزًا.")
    if decisions or actions:
        score += 15
    else:
        missing.append("لا توجد قرارات استجابة مرتبطة بعد.")
    if len(host_groups) + len(network_groups) >= 3:
        score += 10
    score = max(0, min(score, 100))
    if score >= 80:
        label = "جاهزة للمراجعة أو الإغلاق بعد التحقق"
    elif score >= 55:
        label = "قابلة للتحقيق وتحتاج استكمال بعض الأدلة"
    else:
        label = "تحتاج بناء أدلة وربط أوضح"
    return {"score": score, "label_ar": label, "missing_ar": missing}


def build_story(case: Dict[str, Any], asset: str, host_groups: List[Dict[str, Any]], network_groups: List[Dict[str, Any]], links: List[Dict[str, Any]], readiness_row: Dict[str, Any]) -> Dict[str, Any]:
    risk = safe_int(case.get("risk_score"), 0)
    parts: List[str] = []
    parts.append(f"القضية تستهدف الأصل {asset} بدرجة خطر {risk or safe_str(case.get('risk_level'), 'غير محددة')}.")
    if host_groups:
        top = host_groups[0]
        parts.append(f"أقوى دليل على مستوى الجهاز هو: {top.get('title')} بعدد {top.get('count')} حدث.")
    if network_groups:
        topn = network_groups[0]
        parts.append(f"توجد أدلة شبكة مرتبطة بالأصل، أبرزها: {topn.get('title')} بعدد {topn.get('count')} حدث.")
    if links:
        parts.append("يوجد ترابط بين أدلة الجهاز والشبكة لنفس الأصل، وهذا يرفع ثقة التحقيق ويحوّل القضية إلى قضية هجينة.")
    elif host_groups and not network_groups:
        parts.append("القضية ما زالت مبنية أساسًا على أدلة الجهاز؛ يلزم البحث عن أدلة شبكة أو تأكيد عدم وجودها.")
    if readiness_row.get("missing_ar"):
        parts.append("ما يزال التحقيق يحتاج: " + "، ".join(readiness_row.get("missing_ar")[:2]))
    return {
        "title_ar": "قصة تحقيق هجينة" if network_groups else "قصة تحقيق على مستوى الجهاز",
        "summary_ar": parts,
        "analyst_question_ar": "هل توجد أدلة شبكة أو قرارات استجابة كافية لتأكيد مسار الهجوم؟",
    }


def build_next_actions(readiness_row: Dict[str, Any], host_groups: List[Dict[str, Any]], network_groups: List[Dict[str, Any]], identity_profile: Dict[str, Any]) -> List[Dict[str, Any]]:
    actions: List[Dict[str, Any]] = []
    if identity_profile.get("needs_review"):
        actions.append({"id": "review_identity", "label_ar": "راجع هوية الأصل وعناوينه", "priority": 90})
    if host_groups and not network_groups:
        actions.append({"id": "hunt_network_evidence", "label_ar": "ابحث عن أدلة شبكة لنفس الأصل", "priority": 80})
    if network_groups and host_groups:
        actions.append({"id": "confirm_hybrid_case", "label_ar": "اعتمد القضية كتحقيق هجين", "priority": 85})
    if readiness_row.get("score", 0) >= 70:
        actions.append({"id": "prepare_case_report", "label_ar": "حضّر تقرير القضية", "priority": 60})
    actions.append({"id": "keep_watch", "label_ar": "أبق الأصل تحت المراقبة أثناء التحقيق", "priority": 50})
    return sorted(actions, key=lambda x: safe_int(x.get("priority")), reverse=True)[:5]


def load_case(ctx: ServiceContext, case_id: str) -> Dict[str, Any]:
    intel = IntelligenceStore(ctx.store)
    state = CaseStateStore(ctx.store)
    case_item = intel.get_case(case_id)
    if not case_item:
        for row in intel.list_cases(limit=1000):
            if case_id_value(row) == case_id:
                case_item = row
                break
    if not case_item:
        return {}
    return state.merge_case(case_item) or case_item


def build_case_workbench(ctx: ServiceContext, case_id: str) -> Dict[str, Any]:
    case = load_case(ctx, case_id)
    if not case:
        return {}
    runtime = load_runtime(ctx)
    asset_index = runtime["asset_index"]
    asset = case_target(case)
    profile = (asset_index.get("asset_profiles") or {}).get(asset) or {"agent": asset, "confidence": 0, "needs_review": True, "known_ips": []}
    events = relevant_events_for_asset(runtime["events"], asset, asset_index, case)
    grouped = group_events(events, asset_index, sample_limit=6)
    host_groups = [x for x in grouped if x.get("source") == "wazuh"]
    network_groups = [x for x in grouped if x.get("source") == "suricata"]
    links = build_hybrid_links(host_groups, network_groups)

    all_actions = [as_payload(x) for x in ResponseActionsStore(ctx.store).list(limit=1000)]
    linked_actions = [x for x in all_actions if action_matches_case_or_asset(x, case_id, asset)]
    try:
        all_decisions = ResponseGovernanceStore().list(limit=1000)
    except Exception:
        all_decisions = []
    linked_decisions = [x for x in all_decisions if decision_matches_case_or_asset(x, case_id, asset)]

    watchlist = []
    try:
        for item in WatchlistStore(ctx.store).list(include_legacy=True):
            if isinstance(item, dict) and item.get("target_type") == "agent" and item.get("target_value") == asset and item.get("status") == "active":
                watchlist.append(item)
    except Exception:
        pass

    read = readiness(host_groups, network_groups, linked_decisions, linked_actions, profile)
    story = build_story(case, asset, host_groups, network_groups, links, read)
    timeline = build_timeline(case, host_groups, network_groups, linked_decisions, linked_actions)
    effective_sources = sorted(set(safe_list(case.get("sources")) + ["wazuh"] * bool(host_groups) + ["suricata"] * bool(network_groups)))
    effective_type = "hybrid_investigation" if host_groups and network_groups else safe_str(case.get("case_type"), "case")

    return {
        "type": "case_workbench",
        "generated_at": now_iso(),
        "case_id": case_id,
        "case": case,
        "effective_case": {
            **case,
            "effective_case_type": effective_type,
            "effective_sources": effective_sources,
            "is_hybrid": bool(host_groups and network_groups),
            "readiness_score": read.get("score"),
        },
        "asset": asset,
        "identity": profile,
        "metrics": {
            "host_evidence": sum(safe_int(x.get("count")) for x in host_groups),
            "network_evidence": sum(safe_int(x.get("count")) for x in network_groups),
            "host_groups": len(host_groups),
            "network_groups": len(network_groups),
            "hybrid_links": len(links),
            "decisions": len(linked_decisions),
            "actions": len(linked_actions),
            "watchlist": len(watchlist),
        },
        "source_summary": {
            "wazuh": {"groups": len(host_groups), "events": sum(safe_int(x.get("count")) for x in host_groups)},
            "suricata": {"groups": len(network_groups), "events": sum(safe_int(x.get("count")) for x in network_groups)},
        },
        "story": story,
        "host_evidence": host_groups[:50],
        "network_evidence": network_groups[:50],
        "hybrid_links": links,
        "timeline": timeline,
        "decisions": linked_decisions[:100],
        "actions": linked_actions[:100],
        "watchlist": watchlist,
        "readiness": read,
        "next_best_actions": build_next_actions(read, host_groups, network_groups, profile),
    }


def list_case_workbenches(ctx: ServiceContext, limit: int = 100) -> Dict[str, Any]:
    intel = IntelligenceStore(ctx.store)
    state = CaseStateStore(ctx.store)
    rows: List[Dict[str, Any]] = []
    for item in intel.list_cases(limit=limit):
        merged = state.merge_case(item) or item
        cid = case_id_value(merged)
        if not cid:
            continue
        wb = build_case_workbench(ctx, cid)
        if not wb:
            continue
        rows.append({
            "id": cid,
            "title_ar": safe_str(merged.get("title_ar"), "قضية"),
            "status": safe_str(merged.get("status"), "open"),
            "asset": wb.get("asset"),
            "risk_score": merged.get("risk_score"),
            "is_hybrid": wb.get("effective_case", {}).get("is_hybrid"),
            "effective_sources": wb.get("effective_case", {}).get("effective_sources"),
            "readiness_score": wb.get("readiness", {}).get("score"),
            "host_groups": wb.get("metrics", {}).get("host_groups"),
            "network_groups": wb.get("metrics", {}).get("network_groups"),
            "updated_at": merged.get("updated_at") or merged.get("opened_at"),
            "next_best_action_ar": (wb.get("next_best_actions") or [{}])[0].get("label_ar") if wb.get("next_best_actions") else "راجع القضية",
        })
    rows.sort(key=lambda x: (safe_int(x.get("risk_score")), safe_int(x.get("readiness_score")), safe_str(x.get("updated_at"))), reverse=True)
    return {"generated_at": now_iso(), "items": rows, "total": len(rows)}
