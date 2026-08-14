from __future__ import annotations

from typing import Dict, List


def suggest_tuning(patterns: List[Dict]) -> List[str]:
    suggestions: List[str] = []

    families = [str(p.get("family") or "") for p in patterns]

    if any("lab_test_signature" == fam for fam in families):
        suggestions.append("اقتراح suppression للـlab test signatures داخل بيئة الاختبار.")

    if any("container_overlay_noise" == fam for fam in families):
        suggestions.append("اقتراح تخفيض أو استثناء rootcheck المرتبطة بمسارات Docker overlay المعروفة.")

    if any("queue_pressure" == fam for fam in families):
        suggestions.append("اقتراح مراجعة حدود queue pressure حتى لا ترفع ضجيجًا تشغيليًا كقضية أمنية.")

    if any("network_telemetry" == fam for fam in families):
        suggestions.append("اقتراح عدم تحويل network telemetry العادية إلى أولويات تحقيقية.")

    if not suggestions:
        suggestions.append("لا توجد اقتراحات tuning واضحة لهذه القضية حاليًا.")

    return suggestions[:4]
