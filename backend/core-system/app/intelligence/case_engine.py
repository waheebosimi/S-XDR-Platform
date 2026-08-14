from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Dict, List, Set

from .models import SecurityCase, SecurityPattern


SUSPICIOUS_FAMILIES = {
    "promiscuous_mode",
    "possible_rootkit",
    "rootcheck_anomaly",
    "auth_failure",
    "port_exposure_change",
    "network_intrusion",
    "network_alert",
    "network_recon",
    "service_failure",
    "defense_control",
    "agent_blindness",
    "generic_suspicious",
}


def _risk_level(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _confidence(patterns: List[SecurityPattern]) -> float:
    if not patterns:
        return 0.0

    src_count = len({s for p in patterns for s in p.sources})
    max_sev = max(p.max_severity for p in patterns)
    critical_family = any(p.family in {"possible_rootkit", "promiscuous_mode", "agent_blindness"} for p in patterns)

    value = 0.45
    value += src_count * 0.12
    value += min(max_sev / 18.0, 0.25)
    if critical_family:
        value += 0.12
    return round(min(value, 0.98), 2)


def _score(patterns: List[SecurityPattern], watchlisted: bool) -> int:
    max_sev = max((p.max_severity for p in patterns), default=0)
    total_count = sum(p.count for p in patterns)
    families = len({p.family for p in patterns})
    sources = len({s for p in patterns for s in p.sources})
    anomaly = max((p.anomaly_score for p in patterns), default=0)

    score = 0
    score += max_sev * 6
    score += min(total_count, 25)
    score += families * 6
    score += sources * 10
    score += int(anomaly * 20)
    if watchlisted:
        score += 10

    return min(score, 100)


def _make_case(
    case_type: str,
    title_ar: str,
    summary_ar: str,
    patterns: List[SecurityPattern],
    watchlisted: bool,
) -> SecurityCase:
    p0 = patterns[0]
    score = _score(patterns, watchlisted)
    now = datetime.now(timezone.utc).isoformat()
    cid = hashlib.sha1(f"{case_type}|{p0.entity_key}".encode("utf-8")).hexdigest()[:20]

    reasons = [f"{p.title_ar} × {p.count}" for p in patterns[:6]]

    return SecurityCase(
        id=cid,
        case_type=case_type,
        title_ar=title_ar,
        summary_ar=summary_ar,
        target_type=p0.target_type,
        target_value=p0.target_value,
        entity_key=p0.entity_key,
        status="open",
        risk_score=score,
        risk_level=_risk_level(score),
        confidence=_confidence(patterns),
        opened_at=now,
        updated_at=now,
        pattern_ids=[p.id for p in patterns],
        families=sorted({p.family for p in patterns}),
        sources=sorted({s for p in patterns for s in p.sources}),
        evidence=[p.to_dict() for p in patterns[:10]],
        reasons_ar=reasons,
    )


def _group(patterns: List[SecurityPattern]) -> Dict[str, List[SecurityPattern]]:
    out: Dict[str, List[SecurityPattern]] = {}
    for p in patterns:
        # لا نفتح قضية من compliance أو operational أو noise
        if p.security_class not in {"security_critical", "security_relevant"}:
            continue
        out.setdefault(p.entity_key, []).append(p)
    return out


def build_cases(
    patterns: List[SecurityPattern],
    watch_agents: List[str],
    watch_ips: List[str],
) -> List[SecurityCase]:
    grouped = _group(patterns)
    watch_agents_l = {x.lower() for x in watch_agents}
    watch_ips_l = {x.lower() for x in watch_ips}

    cases: List[SecurityCase] = []

    for entity_key, entity_patterns in grouped.items():
        entity_patterns.sort(key=lambda p: (p.max_severity, p.count, p.last_seen), reverse=True)

        target_value = entity_patterns[0].target_value
        target_type = entity_patterns[0].target_type
        families: Set[str] = {p.family for p in entity_patterns}

        watchlisted = (
            target_value.lower() in watch_agents_l
            if target_type == "agent"
            else target_value.lower() in watch_ips_l
        )

        # 1) اختراق/Rootkit محتمل
        if "possible_rootkit" in families:
            rel = [p for p in entity_patterns if p.family in {"possible_rootkit", "rootcheck_anomaly", "service_failure"}]
            cases.append(
                _make_case(
                    "endpoint_compromise_suspicion",
                    "اشتباه اختراق أو Rootkit على الجهاز",
                    "تم رصد مؤشرات قوية على مستوى الجهاز توحي باحتمال وجود ملف مخترق أو تعديل عميق مع شذوذات مصاحبة.",
                    rel,
                    watchlisted,
                )
            )
            continue

        # 2) تشغيل sniffing + rootcheck أو تغير خدمات
        if "promiscuous_mode" in families and (
            "rootcheck_anomaly" in families or "port_exposure_change" in families or "service_failure" in families
        ):
            rel = [
                p for p in entity_patterns
                if p.family in {"promiscuous_mode", "rootcheck_anomaly", "port_exposure_change", "service_failure"}
            ]
            cases.append(
                _make_case(
                    "endpoint_sniffing_and_local_anomaly",
                    "سلوك مراقبة شبكية مع شذوذ محلي على الجهاز",
                    "الجهاز دخل وضع التقاط/مراقبة الشبكة مع مؤشرات إضافية على شذوذ محلي أو تغير في الخدمات.",
                    rel,
                    watchlisted,
                )
            )
            continue

        # 3) خرج من المراقبة أثناء نشاط مريب
        if "agent_blindness" in families and any(
            f in families for f in {"promiscuous_mode", "rootcheck_anomaly", "possible_rootkit", "port_exposure_change"}
        ):
            rel = [
                p for p in entity_patterns
                if p.family in {"agent_blindness", "promiscuous_mode", "rootcheck_anomaly", "possible_rootkit", "port_exposure_change"}
            ]
            cases.append(
                _make_case(
                    "endpoint_became_blind_during_suspicion",
                    "الجهاز خرج من المراقبة أثناء نشاط مريب",
                    "رُصد انقطاع الجهاز عن المراقبة بعد أو أثناء إشارات أمنية مهمة على نفس الهدف.",
                    rel,
                    watchlisted,
                )
            )
            continue

        # 4) محاولات دخول فاشلة متكررة
        if "auth_failure" in families:
            auth_patterns = [p for p in entity_patterns if p.family == "auth_failure"]
            total_auth = sum(p.count for p in auth_patterns)
            if total_auth >= 3 or max((p.max_severity for p in auth_patterns), default=0) >= 7:
                cases.append(
                    _make_case(
                        "repeated_authentication_failures",
                        "محاولات دخول فاشلة متكررة",
                        "ظهرت محاولات دخول فاشلة متعددة أو مرتفعة الخطورة على نفس الجهاز.",
                        auth_patterns,
                        watchlisted,
                    )
                )
                continue

        # 5) تغير خدمات/منافذ بشكل يستحق التحقيق
        if "port_exposure_change" in families:
            rel = [p for p in entity_patterns if p.family in {"port_exposure_change", "service_failure", "defense_control"}]
            if len(rel) >= 1 and sum(p.count for p in rel) >= 2:
                cases.append(
                    _make_case(
                        "suspicious_service_exposure_change",
                        "تغير غير متوقع في الخدمات والمنافذ",
                        "تم رصد تغير في حالة المنافذ أو الخدمات بطريقة تتجاوز التغيير التشغيلي العادي.",
                        rel,
                        watchlisted,
                    )
                )
                continue

        # 6) هدف شبكي مشبوه حقيقي
        if target_type == "ip" and ("network_intrusion" in families or "network_recon" in families):
            rel = [p for p in entity_patterns if p.family in {"network_intrusion", "network_recon", "network_alert"}]
            cases.append(
                _make_case(
                    "suspicious_network_target",
                    "هدف شبكي يستحق التحقيق",
                    "تم رصد نشاط شبكي مهم أو متكرر على نفس الهدف الشبكي ويحتاج متابعة أو حظرًا مدروسًا.",
                    rel,
                    watchlisted,
                )
            )
            continue

        # 7) تجميع متعدد الإشارات
        suspicious = [p for p in entity_patterns if p.family in SUSPICIOUS_FAMILIES]
        if len({p.family for p in suspicious}) >= 2 and sum(p.count for p in suspicious) >= 3:
            cases.append(
                _make_case(
                    "multi_signal_security_case",
                    "قضية متعددة الإشارات على الهدف",
                    "تم رصد أكثر من نمط أمني مترابط على نفس الهدف ضمن نفس النافذة التحليلية.",
                    suspicious[:8],
                    watchlisted,
                )
            )

    cases.sort(key=lambda c: (c.risk_score, c.updated_at), reverse=True)
    return cases