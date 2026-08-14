from __future__ import annotations

from typing import Any, Dict, List, Optional
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import json

ENGINE_VERSION = "sxdr.case_decision.v1"
CRITICAL_COMPROMISE_TERMS = (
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
SEVERE_IMPACT_TERMS = (
    "service unavailable",
    "data loss",
    "destructive",
    "business critical",
    "production outage",
    "critical asset",
    "high impact",
)

def s(v: Any, default: str = "") -> str:
    if v is None:
        return default
    return str(v)

def n(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def clamp(x: int, lo: int = 0, hi: int = 100) -> int:
    return max(lo, min(hi, x))

def is_external_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(s(ip).strip())
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified)
    except Exception:
        return False

def top_group(groups: List[Dict[str, Any]]) -> Dict[str, Any]:
    return max(
        groups or [{}],
        key=lambda g: (
            n(g.get("risk_score")),
            n(g.get("signal_score")),
            n(g.get("severity")),
            n(g.get("count")),
        ),
    )

def group_rule_text(g: Dict[str, Any]) -> str:
    return s(g.get("rule") or g.get("original_rule") or g.get("title_ar")).lower()

def group_text(g: Dict[str, Any]) -> str:
    parts = [
        g.get("rule"),
        g.get("original_rule"),
        g.get("title_ar"),
        g.get("classification"),
        g.get("policy_decision"),
        g.get("explanation_ar"),
        g.get("case_admission"),
        g.get("signal_reason"),
    ]
    for sample in g.get("samples") or []:
        if isinstance(sample, dict):
            parts.extend([
                sample.get("rule"),
                sample.get("title_ar"),
                sample.get("classification"),
                sample.get("policy_decision"),
                sample.get("explanation_ar"),
                sample.get("signal_reason"),
            ])
    return " ".join(s(x) for x in parts if x).lower()

def has_confirmed_compromise(groups: List[Dict[str, Any]]) -> bool:
    for g in groups:
        if g.get("confirmed_compromise") is True or g.get("compromise_confirmed") is True:
            return True
        text = group_text(g)
        if any(term in text for term in CRITICAL_COMPROMISE_TERMS):
            return True
        if s(g.get("classification")).lower() in {"confirmed_compromise", "malware_execution", "ransomware"}:
            return True
    return False

def has_severe_impact(groups: List[Dict[str, Any]]) -> bool:
    for g in groups:
        if g.get("severe_impact") is True or g.get("critical_impact") is True:
            return True
        text = group_text(g)
        if any(term in text for term in SEVERE_IMPACT_TERMS):
            return True
        if n(g.get("severity")) >= 10 and has_confirmed_compromise([g]):
            return True
    return False

def identity_confirmed(groups: List[Dict[str, Any]]) -> bool:
    for g in groups:
        asset = s(g.get("asset") or g.get("target")).strip()
        if not asset or asset in {"unknown", "unidentified_node"}:
            return False
        kind = s(g.get("asset_kind")).lower()
        if kind in {"internal_ip", "external_observable"} and not g.get("identity_mapped"):
            return False
    return True

def infer_case_type(groups: List[Dict[str, Any]]) -> str:
    text = " ".join(group_rule_text(g) for g in groups)
    classes = {s(g.get("classification")).lower() for g in groups}
    sources = {src for g in groups for src in (g.get("sources") or [g.get("source")]) if src}

    if "promiscuous" in text or "sniff" in text:
        return "network_sniffing"
    if "rootcheck" in text or "rootkit" in text:
        return "root_integrity"
    if "authentication failure" in text or "failed password" in text or "login failure" in text:
        return "auth_failure"
    if "out of memory" in text or "running out of memory" in text:
        return "resource_exhaustion"
    if "apparmor" in text and "denied" in text:
        return "policy_denied"
    if "systemd" in text or "service exited" in text:
        return "service_failure"
    if "s-xdr test" in text:
        return "lab_signal"
    if {"wazuh", "suricata"}.issubset(sources):
        return "hybrid_correlation"
    if "critical_signal" in classes:
        return "critical_signal"
    if "suricata" in sources:
        return "network_signal"
    return "endpoint_signal"

def title_for(case_type: str, asset: str, top: Dict[str, Any]) -> str:
    asset = asset or "أصل غير معروف"
    titles = {
        "network_sniffing": f"رصد وضع التقاط شبكة على {asset}",
        "root_integrity": f"اشتباه Rootcheck أو Rootkit على {asset}",
        "auth_failure": f"محاولات مصادقة فاشلة على {asset}",
        "resource_exhaustion": f"ضغط موارد مؤثر على {asset}",
        "policy_denied": f"منع صلاحيات بواسطة AppArmor على {asset}",
        "service_failure": f"فشل خدمة متكرر على {asset}",
        "lab_signal": f"إشارة اختبار S-XDR على {asset}",
        "hybrid_correlation": f"ترابط أدلة جهاز وشبكة على {asset}",
        "network_signal": f"إشارة شبكة مهمة مرتبطة بـ {asset}",
        "critical_signal": f"إشارة حرجة على {asset}",
        "endpoint_signal": f"إشارة جهاز مهمة على {asset}",
    }
    return titles.get(case_type) or f"قضية تشغيلية على {asset}"

def why_opened(groups: List[Dict[str, Any]], case_type: str, is_hybrid: bool) -> List[str]:
    out: List[str] = []
    max_risk = max([n(g.get("risk_score")) for g in groups] or [0])
    max_sev = max([n(g.get("severity")) for g in groups] or [0])
    classifications = {s(g.get("classification")).lower() for g in groups}
    mitre_count = sum(1 for g in groups if g.get("mitre"))

    if max_risk >= 75:
        out.append("risk_score>=75")
    if "critical_signal" in classifications:
        out.append("classification=critical_signal")
    if max_sev >= 8:
        out.append("severity>=8")
    if is_hybrid:
        out.append("wazuh_suricata_overlap")
    if mitre_count:
        out.append("mitre_mapping_present")
    if sum(n(g.get("count")) for g in groups) >= 5:
        out.append("repeated_evidence")
    out.append(f"case_type={case_type}")
    return out

def confidence_score(groups: List[Dict[str, Any]], is_hybrid: bool) -> int:
    max_risk = max([n(g.get("risk_score")) for g in groups] or [0])
    has_canonical = any(
        any(s(sample.get("canonical_event_id")) for sample in (g.get("samples") or []))
        for g in groups
    )
    has_explanation = any(s(g.get("explanation_ar")) for g in groups)
    has_mitre = any(g.get("mitre") for g in groups)

    score = 45
    score += max_risk // 4
    if is_hybrid:
        score += 15
    if has_canonical:
        score += 10
    if has_explanation:
        score += 5
    if has_mitre:
        score += 8
    if not identity_confirmed(groups):
        return min(clamp(score), 70)
    if not is_hybrid:
        return min(clamp(score), 85)
    if is_hybrid and has_canonical:
        score = max(score, 85)
    if has_confirmed_compromise(groups) and has_severe_impact(groups) and has_canonical:
        return clamp(score, 90, 100)
    return min(clamp(score), 95)

def risk_level_for(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 80:
        return "very_high"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"

def response_matrix(case_type: str, risk: int, is_hybrid: bool, groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    actions: List[Dict[str, Any]] = []

    def add(action: str, label: str, safety: str, reason: str, approval: bool = False,
            rollback: bool = False, rollback_action: str = "", executor: str = "sxdr_core",
            enabled: bool = True, verification: str = "audit_log"):
        actions.append({
            "action": action,
            "label_ar": label,
            "safety_level": safety,
            "reason_ar": reason,
            "requires_approval": approval,
            "rollback_supported": rollback,
            "rollback_action": rollback_action,
            "executor": executor,
            "enabled": enabled,
            "verification_method": verification,
        })

    add("check_agent", "فحص حالة الوكيل", "safe", "التحقق من أن وكيل Wazuh متصل ونشط.", False, False, "", "wazuh_api", True, "agent_status")
    add("collect_evidence", "جمع أدلة", "safe", "جمع سياق إضافي قبل أي إجراء مؤثر.", False, False, "", "sxdr_core", True, "case_evidence")
    add("add_watchlist", "إضافة للمراقبة", "safe", "رفع مراقبة الأصل أو المؤشر المرتبط بالقضية.", False, True, "remove_watchlist", "sxdr_core", True, "watchlist_record")

    if case_type in {"network_sniffing", "root_integrity", "hybrid_correlation", "critical_signal"}:
        add("run_full_scan", "تشغيل فحص كامل", "guarded", "الإشارة عالية الخطورة وتحتاج فحصًا أعمق على الأصل.", True, False, "", "wazuh_api", True, "scan_requested")

    external_ips = sorted({
        ip
        for g in groups
        for ip in (g.get("dest_ips") or [])
        if is_external_ip(ip)
    })
    if external_ips and risk >= 75:
        add("block_ip", "حظر عنوان خارجي", "guarded", f"يوجد عنوان خارجي مرتبط بالقضية: {external_ips[0]}.", True, True, "unblock_ip", "wazuh_active_response", False, "active_response_log")

    if risk >= 90 and case_type in {"root_integrity", "network_sniffing", "hybrid_correlation"}:
        add("isolate_endpoint", "عزل الأصل", "dangerous", "إجراء عالي التأثير لا يُفعّل إلا بعد تجهيز executor وrollback.", True, True, "release_endpoint", "wazuh_active_response", False, "active_response_log")

    return actions

def possible_guarded_responses(recommended: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [x for x in recommended if x.get("safety_level") in {"guarded", "dangerous"}]

def build_cases_v2(
    groups: List[Dict[str, Any]],
    group_events: Dict[str, List[Dict[str, Any]]],
    legacy_cases: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    by_asset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for g in groups:
        asset = s(g.get("asset") or g.get("target"))
        if not asset or asset == "unidentified_node":
            continue
        risk = n(g.get("risk_score"))
        cls = s(g.get("classification")).lower()
        sev = n(g.get("severity"))
        if risk >= 70 or cls == "critical_signal" or sev >= 8 or g.get("is_hybrid"):
            by_asset[asset].append(g)

    cases: List[Dict[str, Any]] = []

    for asset, gs in by_asset.items():
        top = top_group(gs)
        sources = sorted({src for g in gs for src in (g.get("sources") or [g.get("source")]) if src})
        host = [g for g in gs if g.get("source") == "wazuh"]
        net = [g for g in gs if g.get("source") == "suricata"]
        is_hybrid = bool(host and net)

        case_type = infer_case_type(gs)
        risk = max([n(g.get("risk_score")) for g in gs] + [n(top.get("signal_score")), n(top.get("severity")) * 10])
        risk = clamp(risk)
        title_ar = title_for(case_type, asset, top)

        seed = f"{asset}|{case_type}|{'|'.join(sorted(s(g.get('group_id')) for g in gs))}"
        case_id = hashlib.sha1(seed.encode()).hexdigest()[:20]
        # S-XDR FINAL HYBRID GUARD BEFORE WHY_OPENED
        if not is_hybrid and case_type in {"hybrid", "hybrid_correlation", "hybrid_investigation"}:
            if net and not host:
                case_type = "network_signal"
            else:
                case_type = "critical_signal"

        reasons = why_opened(gs, case_type, is_hybrid)
        confidence = confidence_score(gs, is_hybrid)
        calibrated_risk = _sxdr_calibrated_risk_score(risk, is_hybrid, len(host), len(net), gs)
        recommended = response_matrix(case_type, calibrated_risk, is_hybrid, gs)

        evidence_count = sum(n(g.get("count") or g.get("event_count")) for g in gs)
        updated_at = max([s(g.get("last_seen")) for g in gs] or [""])
        explanation = s(top.get("explanation_ar")) or "تم فتح القضية بناءً على درجة خطر مرتفعة وأدلة مرتبطة بالأصل."

        correlation_axes = [
            {"axis": "asset_match", "ok": True, "label_ar": "نفس الأصل", "detail_ar": f"الأدلة منسوبة إلى {asset}."},
            {"axis": "risk_threshold", "ok": risk >= 70, "label_ar": "تجاوز عتبة الخطر", "detail_ar": f"درجة الخطر المحسوبة {risk}."},
            {"axis": "classification", "ok": True, "label_ar": "تصنيف الإشارة", "detail_ar": f"نوع القضية: {case_type}."},
            {"axis": "host_network_overlap", "ok": is_hybrid, "label_ar": "تقاطع جهاز/شبكة", "detail_ar": "يوجد دليل من Wazuh وSuricata." if is_hybrid else "القضية مبنية على مصدر رئيسي واحد."},
        ]

        cases.append({
            "id": case_id,
            "case_id": case_id,
            "engine_version": ENGINE_VERSION,
            "title_ar": title_ar,
            "case_type": case_type,
            "status": "in_review",
            "asset": asset,
            "risk_score": calibrated_risk,
            "risk_level": risk_level_for(calibrated_risk),
            "confidence_score": confidence,
            "risk_calibrated": _sxdr_risk_was_calibrated(risk, is_hybrid, len(host), len(net), gs),
            "risk_calibration_reason_ar": _sxdr_risk_calibration_reason(risk, calibrated_risk, is_hybrid, gs),
            "confidence_explanation": [
                "تم احتساب الثقة من درجة الخطر، وجود Canonical Event ID، مصادر الأدلة، والتكرار.",
                explanation,
            ],
            "case_reason_ar": f"تم فتح القضية لأن {asset} أظهر {title_ar} مع درجة خطر {calibrated_risk}.",
            "why_opened": reasons,
            "is_hybrid": is_hybrid,
            "effective_sources": sources,
            "readiness_score": clamp(60 + (20 if is_hybrid else 0) + (10 if confidence >= 80 else 0)),
            "host_groups": len(host),
            "network_groups": len(net),
            "evidence_count": evidence_count,
            "updated_at": updated_at,
            "next_best_action_ar": "ابدأ بإجراءات آمنة: فحص الوكيل، جمع الأدلة، ثم المراقبة. الإجراءات المؤثرة تتطلب اعتمادًا.",
            "correlation_axes": correlation_axes,
            "group_ids": [g.get("group_id") for g in gs],
            "rule_matches": [
                {
                    "id": f"{case_type}-decision",
                    "title_ar": title_ar,
                    "severity": n(top.get("severity")),
                    "asset": asset,
                    "confidence": confidence,
                    "reason_ar": explanation,
                    "recommended_action_ar": "نفذ الإجراءات الآمنة أولًا، ثم اعتمد أي إجراء guarded حسب السياسة.",
                    "evidence_count": evidence_count,
                    "sources": sources,
                    "playbook_hint": f"{case_type}_triage",
                }
            ],
            "recommended_responses": recommended,
            "possible_guarded_responses": possible_guarded_responses(recommended),
        })

    if not cases and legacy_cases:
        return legacy_cases

    cases.sort(key=lambda c: (n(c.get("risk_score")), n(c.get("confidence_score")), s(c.get("updated_at"))), reverse=True)
    return cases

def build_response_items_v2(cases: List[Dict[str, Any]], state: Dict[str, Any]) -> List[Dict[str, Any]]:
    decisions = state.get("decisions", {}) if isinstance(state, dict) else {}
    rows: List[Dict[str, Any]] = []

    for case in cases:
        for rec in case.get("recommended_responses") or []:
            if not rec.get("enabled", True):
                continue

            action = s(rec.get("action"))
            did = "resp-" + s(case.get("id")) + "-" + action
            existing = decisions.get(did, {}) if isinstance(decisions, dict) else {}

            approval = bool(rec.get("requires_approval"))
            safety = s(rec.get("safety_level"), "safe")
            default_status = "pending_approval" if approval or safety in {"guarded", "dangerous"} else "ready"

            rows.append({
                "id": did,
                "case_id": case.get("id"),
                "asset": case.get("asset"),
                "action": existing.get("action") or action,
                "action_label_ar": rec.get("label_ar"),
                "title_ar": rec.get("label_ar") or "استجابة مقترحة",
                "reason_ar": existing.get("reason_ar") or rec.get("reason_ar") or case.get("case_reason_ar"),
                "why_ar": existing.get("why_ar") or rec.get("reason_ar") or case.get("case_reason_ar"),
                "automation_reason_ar": "تم توليد الاستجابة من Case Decision Engine بناءً على نوع القضية ودرجة الخطر.",
                "origin": existing.get("origin") or "case_decision_engine",
                "actor": existing.get("actor"),
                "executed_by": existing.get("executed_by"),
                "executed_at": existing.get("executed_at"),
                "status": existing.get("status") or default_status,
                "risk": n(case.get("risk_score")),
                "risk_level": case.get("risk_level"),
                "case_type": case.get("case_type"),
                "safety_level": safety,
                "requires_approval": approval,
                "rollback_supported": bool(rec.get("rollback_supported")),
                "rollback_action": rec.get("rollback_action") or "",
                "executor": rec.get("executor") or "sxdr_core",
                "verification_method": rec.get("verification_method") or "audit_log",
                "updated_at": existing.get("updated_at") or case.get("updated_at") or now_iso(),
                "result_summary": existing.get("result_summary"),
                "proof": existing.get("proof") or {},
                "result": existing.get("result") or {},
                "audit": existing.get("audit") or [],
            })

    rows.sort(key=lambda r: (n(r.get("risk")), 1 if r.get("status") == "pending_approval" else 0), reverse=True)
    return rows


# S-XDR FINAL RISK CALIBRATION SOURCE GUARD
def _sxdr_calibrated_risk_score(risk, is_hybrid, host_count, net_count, groups=None):
    """
    NIST SP 800-30 style risk calibration: likelihood x impact.
    Critical bands require confirmed compromise or severe impact, not only correlation.
    """
    try:
        r = int(risk or 0)
        h = int(host_count or 0)
        net = int(net_count or 0)
    except Exception:
        return risk

    rows = groups or []
    confirmed = has_confirmed_compromise(rows)
    severe = has_severe_impact(rows)

    if confirmed and severe and is_hybrid and h > 0 and net > 0:
        return clamp(r)
    if confirmed or severe:
        return min(clamp(r), 89)
    if is_hybrid and h > 0 and net > 0:
        return min(clamp(r), 89)
    return min(clamp(r), 79)

def _sxdr_risk_calibration_reason(raw_risk, calibrated_risk, is_hybrid, groups=None):
    if int(raw_risk or 0) == int(calibrated_risk or 0):
        return None
    if is_hybrid:
        return "تمت معايرة الخطر لأن الترابط بين Wazuh وSuricata يرفع الثقة، لكنه لا يرفع الخطر إلى Critical دون اختراق مؤكد أو أثر حرج واضح."
    return "تمت معايرة الخطر لأن القضية من مصدر واحد ولا يوجد اختراق مؤكد أو أثر حرج واضح."


def _sxdr_risk_was_calibrated(risk, is_hybrid, host_count, net_count, groups=None):
    try:
        calibrated = _sxdr_calibrated_risk_score(risk, is_hybrid, host_count, net_count, groups or [])
        return int(calibrated or 0) != int(risk or 0)
    except Exception:
        return False
