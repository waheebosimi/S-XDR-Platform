from __future__ import annotations

from typing import Any, Dict, List

from app.response.governance_store import action_safety


def explain_decision(decision: Dict[str, Any]) -> Dict[str, Any]:
    action = str(decision.get("action") or "")
    target = str(decision.get("target_value") or "")
    target_type = str(decision.get("target_type") or "")
    reason = str(decision.get("reason") or "")
    safety = action_safety(action)
    evidence = decision.get("evidence") if isinstance(decision.get("evidence"), list) else []

    why: List[str] = []
    if reason:
        why.append(reason)
    if decision.get("case_id"):
        why.append(f"مرتبط بالقضية {decision.get('case_id')}.")
    if evidence:
        why.append(f"يعتمد على {len(evidence)} دليل/مؤشر مرتبط.")
    if not why:
        why.append("تم إنشاء القرار يدويًا ويحتاج مراجعة المحلل قبل التنفيذ.")

    risks: List[str] = []
    if safety["level"] >= 3:
        risks.append("هذا إجراء عالي الأثر وقد يؤثر على توفر الأصل أو أعمال المستخدمين.")
    if action in {"block_ip", "unblock_ip"}:
        risks.append("يجب التأكد من أن عنوان IP ليس عنوانًا داخليًا أو خدمة موثوقة قبل الحظر.")
    if action in {"kill_process", "stop_service"}:
        risks.append("قد يؤدي الإجراء إلى توقف خدمة أو فقدان بيانات غير محفوظة.")
    if not risks:
        risks.append("المخاطر منخفضة نسبيًا لأن الإجراء قابل للمراجعة أو التراجع.")

    next_steps: List[str] = []
    if decision.get("status") == "pending":
        next_steps.append("راجع الأدلة المرتبطة قبل الاعتماد.")
        next_steps.append("اعتمد القرار فقط إذا كان الهدف والقضية والسبب واضحين.")
    elif decision.get("status") == "approved":
        next_steps.append("نفذ القرار من طابور الاستجابة وسجّل النتيجة.")
    elif decision.get("status") in {"executed", "requested"}:
        next_steps.append("راقب الأصل بعد التنفيذ وراجع ما إذا انخفض الخطر.")
    else:
        next_steps.append("احتفظ بالقرار في السجل للرجوع إليه أثناء التقرير.")

    return {
        "summary_ar": f"{safety['label_ar']} على {target_type}:{target}" if target else safety["label_ar"],
        "why": why,
        "risks": risks,
        "next_steps": next_steps,
        "approval_required": bool(safety["approval_required"]),
        "rollback_supported": bool(safety["rollback_supported"]),
        "safety_level": safety["level"],
    }
