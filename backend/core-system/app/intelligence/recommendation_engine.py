from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import List

from .models import Recommendation, SecurityCase


def _make_rec(
    case: SecurityCase,
    action: str,
    target_type: str,
    target_value: str | None,
    title_ar: str,
    rationale_ar: str,
    mode: str,
) -> Recommendation:
    rid = hashlib.sha1(f"{case.id}|{action}|{target_type}|{target_value or 'none'}".encode("utf-8")).hexdigest()[:20]
    return Recommendation(
        id=rid,
        case_id=case.id,
        action=action,
        target_type=target_type,
        target_value=target_value,
        risk=case.risk_level,
        confidence=case.confidence,
        source="sxdr",
        title_ar=title_ar,
        rationale_ar=rationale_ar,
        mode=mode,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def build_recommendations(cases: List[SecurityCase]) -> List[Recommendation]:
    recs: List[Recommendation] = []

    for case in cases:
        ttype = case.target_type
        tvalue = case.target_value

        if case.case_type in {"endpoint_compromise_suspicion", "endpoint_sniffing_and_local_anomaly"}:
            recs.append(
                _make_rec(
                    case,
                    action="add_watchlist",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="رفع الجهاز إلى قائمة المراقبة",
                    rationale_ar="القضية تحمل مؤشرات اختراق أو سلوك مراقبة/شذوذ قوي، وأفضل خطوة أولى آمنة هي رفع الهدف إلى قائمة المراقبة والتحقيق الفوري.",
                    mode="manual",
                )
            )
            continue

        if case.case_type == "endpoint_became_blind_during_suspicion":
            recs.append(
                _make_rec(
                    case,
                    action="investigate_endpoint",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="التحقيق الفوري في الجهاز",
                    rationale_ar="الجهاز خرج من المراقبة أثناء وجود نشاط مريب، لذلك يجب اعتباره أولوية تحقيق مباشرة.",
                    mode="manual",
                )
            )
            continue

        if case.case_type == "repeated_authentication_failures":
            recs.append(
                _make_rec(
                    case,
                    action="investigate_endpoint",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="مراجعة الجهاز وسياق الدخول",
                    rationale_ar="ظهرت محاولات دخول فاشلة متكررة، ويجب مراجعة الحساب والسجل الزمني على الجهاز قبل أي إجراء تنفيذي.",
                    mode="manual",
                )
            )
            continue

        if case.case_type == "suspicious_service_exposure_change":
            recs.append(
                _make_rec(
                    case,
                    action="add_watchlist",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="إضافة الهدف إلى قائمة المراقبة",
                    rationale_ar="تغير الخدمات والمنافذ لا يبدو مجرد تغيير تشغيلي بسيط، ويستحق رفع أولوية المتابعة.",
                    mode="manual",
                )
            )
            continue

        if case.case_type == "suspicious_network_target":
            recs.append(
                _make_rec(
                    case,
                    action="block_ip",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="اقتراح حظر عنوان IP",
                    rationale_ar="تم رصد نشاط شبكي يستحق الإيقاف أو التقييد، ويمكن اقتراح الحظر كخطوة دفاعية أولية بعد المراجعة.",
                    mode="manual",
                )
            )
            continue

        if case.case_type == "multi_signal_security_case":
            recs.append(
                _make_rec(
                    case,
                    action="add_watchlist",
                    target_type=ttype,
                    target_value=tvalue,
                    title_ar="رفع الهدف للمراقبة والتحقيق",
                    rationale_ar="القضية تحتوي على أكثر من إشارة مترابطة، لذلك نرفع الهدف للمراقبة تمهيدًا لقرار استجابة أدق.",
                    mode="manual",
                )
            )

    recs.sort(key=lambda r: (r.risk, r.confidence, r.created_at), reverse=True)
    return recs