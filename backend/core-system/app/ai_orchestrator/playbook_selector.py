from __future__ import annotations

from typing import Any, Dict, List


PLAYBOOKS = {
    "endpoint_compromise_suspicion": {
        "name": "endpoint_compromise_playbook",
        "steps_ar": [
            "تثبيت الهدف في قائمة المراقبة وعدم خفض أولويته.",
            "مراجعة الملفات أو المؤشرات الشاذة المرتبطة بالقضية.",
            "مراجعة الخدمات أو المنافذ التي تغيرت على الأصل.",
            "مقارنة الحالة بقضايا مشابهة والتحقق من تكرار النمط.",
        ],
    },
    "endpoint_sniffing_and_local_anomaly": {
        "name": "sniffing_anomaly_playbook",
        "steps_ar": [
            "تأكيد ما إذا كان وضع المراقبة الشبكية متوقعًا أم غير طبيعي.",
            "فحص العمليات أو الخدمات المرتبطة بالحدث محليًا.",
            "التحقق من أي rootcheck أو service failure مرتبطة بالنافذة نفسها.",
            "رفع الهدف للمراقبة وتحديد ما إذا كانت هناك حاجة لتصعيد إضافي.",
        ],
    },
    "endpoint_became_blind_during_suspicion": {
        "name": "blindness_during_suspicion_playbook",
        "steps_ar": [
            "اعتبار الهدف أولوية مرتفعة لأن المراقبة انقطعت أثناء نشاط مريب.",
            "التحقق من آخر مؤشرات ظهرت قبل الانقطاع.",
            "مراجعة القنوات البديلة للتيليمتري إن وجدت.",
            "تقييم ما إذا كانت الحالة تستدعي تصعيدًا يدويًا مباشرًا.",
        ],
    },
    "repeated_authentication_failures": {
        "name": "auth_failure_playbook",
        "steps_ar": [
            "مراجعة الحسابات أو الجلسات المرتبطة بمحاولات الدخول الفاشلة.",
            "التمييز بين خطأ استخدام وبين نمط استهداف حقيقي.",
            "ربط الفشل بأي نشاط شبكي أو تغيّر خدمات على الهدف.",
        ],
    },
    "suspicious_service_exposure_change": {
        "name": "service_exposure_playbook",
        "steps_ar": [
            "مراجعة المنافذ أو الخدمات التي تغيرت في النافذة نفسها.",
            "التحقق من كون التغيير مخططًا أم غير متوقع.",
            "ربط التغيير بأي rootcheck أو إشارات دفاع أو فشل خدمات.",
        ],
    },
    "suspicious_network_target": {
        "name": "network_target_playbook",
        "steps_ar": [
            "التحقق من السياق الشبكي والاتجاه والزمن المرتبط بالقضية.",
            "التمييز بين حركة متوقعة وبين نمط يحتاج احتواء أو حظر.",
            "مراجعة ما إذا كان الهدف محليًا أم عامًا أم محميًا.",
        ],
    },
    "multi_signal_security_case": {
        "name": "multi_signal_playbook",
        "steps_ar": [
            "البدء بالأعلى خطورة من بين الأنماط المرتبطة.",
            "تجميع القصة الزمنية وربطها بالهدف نفسه.",
            "اختيار الاستجابة الأقل مخاطرة والأعلى قيمة تحقيقية أولًا.",
        ],
    },
}


def choose_playbook(case_item: Dict[str, Any], recommendations: List[Dict[str, Any]]) -> Dict[str, Any]:
    case_type = case_item.get("case_type") or "multi_signal_security_case"
    picked = PLAYBOOKS.get(case_type, PLAYBOOKS["multi_signal_security_case"])

    suggested_action = None
    if recommendations:
        suggested_action = recommendations[0].get("action")

    return {
        "name": picked["name"],
        "steps_ar": picked["steps_ar"],
        "suggested_action": suggested_action,
    }
