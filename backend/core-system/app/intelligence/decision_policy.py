from __future__ import annotations

from typing import List

from app.response.guards import is_in_protected_cidrs, is_protected_agent, is_public_ipv4
from .models import Recommendation


def _safe_public_ip(value: str | None) -> bool:
    if not value:
        return False
    return is_public_ipv4(value) and not is_in_protected_cidrs(value)


def apply_decision_policy(recommendations: List[Recommendation]) -> List[Recommendation]:
    output: List[Recommendation] = []

    for rec in recommendations:
        action = rec.action
        ttype = rec.target_type
        tvalue = rec.target_value or ""
        risk = rec.risk
        confidence = float(rec.confidence or 0)

        # القاعدة العامة: manual
        rec.mode = "manual"

        # إذا كان IP غير صالح للحظر، نخفض القرار إلى investigate_endpoint أو no_action
        if action == "block_ip" and ttype == "ip":
            if not _safe_public_ip(tvalue):
                rec.action = "investigate_endpoint"
                rec.title_ar = "التحقيق في الهدف بدل الحظر"
                rec.rationale_ar = (
                    rec.rationale_ar
                    + " | تم خفض الإجراء لأن عنوان IP خاص أو محمي أو غير مناسب للحظر المباشر."
                )
                rec.mode = "manual"
                output.append(rec)
                continue

            # critical + confidence عالي جدًا = يمكن أن يكون auto
            if risk == "critical" and confidence >= 0.9:
                rec.mode = "auto"
            else:
                rec.mode = "manual"

            output.append(rec)
            continue

        # watchlist على agent
        if action == "add_watchlist" and ttype == "agent":
            if is_protected_agent(tvalue):
                rec.mode = "manual"
            elif risk in {"high", "critical"} and confidence >= 0.8:
                rec.mode = "auto"
            else:
                rec.mode = "manual"

            output.append(rec)
            continue

        # watchlist على ip
        if action == "add_watchlist" and ttype == "ip":
            if _safe_public_ip(tvalue) and risk in {"high", "critical"} and confidence >= 0.8:
                rec.mode = "auto"
            else:
                rec.mode = "manual"

            output.append(rec)
            continue

        # investigate دائمًا يدوي
        if action == "investigate_endpoint":
            rec.mode = "manual"
            output.append(rec)
            continue

        output.append(rec)

    return output