from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional


def _s(value: Any) -> str:
    return str(value or "").strip()


def _lower_blob(parts: Iterable[Any]) -> str:
    return " ".join(_s(x).lower() for x in parts if _s(x))


def _raw(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("raw")
    return raw if isinstance(raw, dict) else {}


def _raw_signature(event: Dict[str, Any]) -> str:
    raw = _raw(event)
    alert = raw.get("alert")
    if isinstance(alert, dict):
        return _s(alert.get("signature"))
    return ""


def raw_title(event_or_title: Any) -> str:
    if isinstance(event_or_title, dict):
        event = event_or_title
        raw = _raw(event)
        for value in (
            event.get("title_ar"), event.get("title"), event.get("rule"), event.get("alert"),
            _raw_signature(event), event.get("description"), raw.get("event_type"), event.get("event_type"),
        ):
            text = _s(value)
            if text:
                return text
        return "حدث أمني"
    return _s(event_or_title) or "حدث أمني"


_RULES: List[Dict[str, Any]] = [
    {
        "id": "wazuh-rootcheck",
        "patterns": ["rootcheck", "rootkit", "trojaned version", "trojan"],
        "title_ar": "مؤشر شذوذ عميق على الجهاز",
        "category_ar": "تهديد على مستوى الجهاز",
        "evidence_type": "host",
        "explanation_ar": "رصد Wazuh مؤشرًا قد يدل على ملف معدل أو Rootkit أو تغير عميق داخل النظام.",
        "recommended_action_ar": "افتح أو حدّث قضية، راجع الأدلة، وضع الأصل تحت المراقبة قبل أي عزل كامل.",
        "mitre": {"id": "T1014", "name": "Rootkit", "tactic": "Defense Evasion"},
        "priority_hint": 25,
    },
    {
        "id": "wazuh-promiscuous",
        "patterns": ["promiscuous", "sniffing", "sniff"],
        "title_ar": "وضع التقاط الشبكة مفعل على الجهاز",
        "category_ar": "مراقبة أو تنصت شبكي محتمل",
        "evidence_type": "host",
        "explanation_ar": "تم رصد واجهة شبكة تعمل بوضع يسمح بالتقاط حزم ليست موجهة للجهاز مباشرة، وهذا قد يكون مشروعًا للتحليل أو مؤشر تنصت.",
        "recommended_action_ar": "تحقق هل الوضع مقصود لأغراض اختبار، واربطه بأي تنبيهات شبكة قريبة قبل التصعيد.",
        "mitre": {"id": "T1040", "name": "Network Sniffing", "tactic": "Collection"},
        "priority_hint": 20,
    },
    {
        "id": "wazuh-listened-ports",
        "patterns": ["listened ports", "listening ports", "netstat", "new port opened", "port opened", "port closed"],
        "title_ar": "تغير في المنافذ المفتوحة على الجهاز",
        "category_ar": "تغير سطح الهجوم",
        "evidence_type": "host",
        "explanation_ar": "تغيرت حالة المنافذ المستمعة على الجهاز، وقد يشير ذلك إلى خدمة جديدة أو تغير غير متوقع في سطح الهجوم.",
        "recommended_action_ar": "راجع المنفذ والخدمة المالكة له وقارن التغير مع أي فحص شبكي أو قضية نشطة.",
        "mitre": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        "priority_hint": 16,
    },
    {
        "id": "wazuh-disconnected",
        "patterns": ["agent disconnected", "wazuh agent disconnected", "disconnected"],
        "title_ar": "انقطاع اتصال وكيل Wazuh",
        "category_ar": "فقدان رؤية على الأصل",
        "evidence_type": "host",
        "explanation_ar": "انقطع اتصال وكيل Wazuh، وهذا يقلل القدرة على مراقبة الجهاز وقد يحدث بسبب مشكلة تشغيلية أو محاولة تعطيل.",
        "recommended_action_ar": "تحقق من اتصال الجهاز والوكيل، ولا تعتمد على غياب التنبيهات كدليل سلامة.",
        "mitre": {"id": "T1562", "name": "Impair Defenses", "tactic": "Defense Evasion"},
        "priority_hint": 18,
    },
    {
        "id": "wazuh-started",
        "patterns": ["wazuh agent started", "agent started"],
        "title_ar": "بدء تشغيل وكيل Wazuh",
        "category_ar": "حالة وكيل المراقبة",
        "evidence_type": "host",
        "explanation_ar": "بدأ وكيل Wazuh بالعمل على الجهاز، وهو حدث تشغيلي يفيد في بناء التسلسل الزمني.",
        "recommended_action_ar": "استخدمه كمرجع زمني ولا تصعده منفردًا إلا إذا تبعه انقطاع أو أحداث حرجة.",
        "priority_hint": 3,
    },
    {
        "id": "service-failure",
        "patterns": ["service exited", "systemd", "failed", "failure"],
        "title_ar": "توقف خدمة أو فشل تشغيلي على الجهاز",
        "category_ar": "استقرار النظام",
        "evidence_type": "host",
        "explanation_ar": "ظهرت مؤشرات فشل خدمة أو توقف غير طبيعي، وقد يكون تشغيليًا أو مرتبطًا بنشاط غير مرغوب.",
        "recommended_action_ar": "راجع اسم الخدمة وسياقها، واربطها بالتنبيهات الأخرى قبل إنشاء قرار استجابة.",
        "priority_hint": 8,
    },
    {
        "id": "process-crash",
        "patterns": ["segfault", "crash", "core dumped"],
        "title_ar": "تعطل عملية على الجهاز",
        "category_ar": "استقرار العمليات",
        "evidence_type": "host",
        "explanation_ar": "تعطلت عملية أو حدث خطأ ذاكرة. غالبًا تشغيلي، لكنه يصبح مهمًا إذا ترافق مع تنبيه أمني.",
        "recommended_action_ar": "راجع العملية المتأثرة وتكرارها، واربطها بأي قضية أو تغيرات ملفات.",
        "priority_hint": 6,
    },
    {
        "id": "apparmor-denied",
        "patterns": ["apparmor", "denied"],
        "title_ar": "منع صلاحية بواسطة AppArmor",
        "category_ar": "منع سياسة حماية",
        "evidence_type": "host",
        "explanation_ar": "منع AppArmor عملية من تنفيذ إجراء غير مسموح به، وقد يكون سلوكًا طبيعيًا أو محاولة تجاوز سياسة.",
        "recommended_action_ar": "راجع العملية والمسار الممنوع، ولا تصعده وحده إلا إذا تكرر أو ارتبط بقضية.",
        "priority_hint": 5,
    },
    {
        "id": "usb-attached",
        "patterns": ["usb", "attached storage", "storage"],
        "title_ar": "تم توصيل وسائط تخزين USB",
        "category_ar": "وسائط خارجية",
        "evidence_type": "host",
        "explanation_ar": "تم توصيل وسائط تخزين بالجهاز. هذا مهم في التحقيقات إذا ترافق مع نسخ ملفات أو قضية نشطة.",
        "recommended_action_ar": "تحقق من المستخدم والوقت، واربطه بسياسة استخدام الوسائط أو قضية مفتوحة.",
        "priority_hint": 4,
    },
    {
        "id": "pam-login-opened",
        "patterns": ["pam: login session opened", "session opened", "login session opened"],
        "title_ar": "فتح جلسة دخول على الجهاز",
        "category_ar": "نشاط مستخدم",
        "evidence_type": "host",
        "explanation_ar": "تم فتح جلسة دخول، ويستخدم كدليل زمني عند تحليل أحداث الجهاز.",
        "recommended_action_ar": "اربطه بالمستخدم والوقت والتنبيهات القريبة إذا وجدت.",
        "priority_hint": 2,
    },
    {
        "id": "pam-login-closed",
        "patterns": ["pam: login session closed", "session closed", "login session closed"],
        "title_ar": "إغلاق جلسة دخول على الجهاز",
        "category_ar": "نشاط مستخدم",
        "evidence_type": "host",
        "explanation_ar": "تم إغلاق جلسة دخول، ويفيد في فهم تسلسل نشاط المستخدم.",
        "recommended_action_ar": "استخدمه كحدث سياقي وليس كتنبيه مستقل إلا عند وجود مؤشرات أخرى.",
        "priority_hint": 1,
    },
    {
        "id": "suricata-scan",
        "patterns": ["nmap", "scan", "et scan", "port scan", "portsweep"],
        "title_ar": "مؤشر فحص أو استطلاع شبكي",
        "category_ar": "استطلاع الشبكة",
        "evidence_type": "network",
        "explanation_ar": "رصدت Suricata نمطًا يشبه فحص منافذ أو استطلاعًا شبكيًا. يجب تحديد المصدر والوجهة وربطه بالأصل.",
        "recommended_action_ar": "راجع المصدر والوجهة، واربط التنبيه بالأصل أو أضف IP للمراقبة إذا تكرر.",
        "mitre": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
        "priority_hint": 18,
    },
    {
        "id": "suricata-icmp-test",
        "patterns": ["icmp", "s-xdr test: any icmp"],
        "title_ar": "تنبيه ICMP من Suricata",
        "category_ar": "نشاط شبكة",
        "evidence_type": "network",
        "explanation_ar": "تم رصد حركة ICMP مطابقة لقاعدة Suricata. قد تكون اختبارًا أو استطلاعًا حسب المصدر والتكرار.",
        "recommended_action_ar": "راجع هل القاعدة اختبارية، ثم تحقق من المصدر والوجهة قبل التصعيد.",
        "priority_hint": 8,
    },
    {
        "id": "suricata-http-test",
        "patterns": ["http traffic", "s-xdr test: http"],
        "title_ar": "تنبيه HTTP من Suricata",
        "category_ar": "نشاط ويب شبكي",
        "evidence_type": "network",
        "explanation_ar": "رصدت Suricata حركة HTTP مطابقة لقاعدة تنبيه. يجب تمييز الاختبار من الحركة الضارة.",
        "recommended_action_ar": "راجع عنوان المصدر والوجهة والتكرار، واربطه بالأصل إذا كان داخليًا.",
        "priority_hint": 7,
    },
    {
        "id": "suricata-alert-generic",
        "patterns": ["suricata", "alert"],
        "title_ar": "تنبيه شبكي من Suricata",
        "category_ar": "تنبيه شبكة",
        "evidence_type": "network",
        "explanation_ar": "رصدت Suricata تنبيهًا شبكيًا يحتاج ربطًا بالأصل والاتجاه قبل اتخاذ قرار.",
        "recommended_action_ar": "راجع المصدر والوجهة، ثم اربط التنبيه بقضية أو أصل إذا كان داخليًا.",
        "priority_hint": 10,
    },
    {
        "id": "dns-background",
        "patterns": ["dns"],
        "title_ar": "حدث DNS",
        "category_ar": "حركة شبكة خلفية",
        "evidence_type": "network_context",
        "explanation_ar": "حدث DNS سياقي من Suricata. لا يعد تهديدًا وحده إلا إذا ارتبط بوجهة مشبوهة أو تكرار غير طبيعي.",
        "recommended_action_ar": "استخدمه كسياق في التحقيق ولا تصعده منفردًا.",
        "priority_hint": 0,
    },
]


def _candidate_blob(event_or_title: Any, source: str = "", event_type: str = "") -> str:
    if isinstance(event_or_title, dict):
        event = event_or_title
        raw = _raw(event)
        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
        return _lower_blob([
            raw_title(event), event.get("rule"), event.get("title"), event.get("description"), event.get("category_ar"),
            event.get("event_type"), raw.get("event_type"), alert.get("signature") if isinstance(alert, dict) else "",
            alert.get("category") if isinstance(alert, dict) else "", source, event_type,
        ])
    return _lower_blob([event_or_title, source, event_type])


def _match_rule(blob: str) -> Optional[Dict[str, Any]]:
    # Specific rules first; generic Suricata/DNS last.
    for rule in _RULES:
        for pat in rule.get("patterns") or []:
            if pat.lower() in blob:
                return rule
    return None


def classify_detection(event_or_title: Any, source: str = "", event_type: str = "") -> Dict[str, Any]:
    blob = _candidate_blob(event_or_title, source, event_type)
    rule = _match_rule(blob)
    if rule:
        return dict(rule)
    src = _s(source).lower()
    et = _s(event_type).lower()
    if src == "suricata" or et in {"alert", "dns", "http", "tls", "flow"}:
        if et and et != "alert":
            return {
                "id": f"suricata-{et}-context",
                "title_ar": f"حدث {et.upper()} شبكي",
                "category_ar": "حركة شبكة خلفية",
                "evidence_type": "network_context",
                "explanation_ar": "حدث شبكي سياقي يفيد في التحقيق لكنه لا يعني تهديدًا وحده.",
                "recommended_action_ar": "استخدمه كسياق عند وجود تنبيه أو قضية مرتبطة.",
                "priority_hint": 0,
            }
        return {
            "id": "suricata-alert-generic",
            "title_ar": "تنبيه شبكي من Suricata",
            "category_ar": "تنبيه شبكة",
            "evidence_type": "network",
            "explanation_ar": "تنبيه شبكي يحتاج ربطًا بالأصل والاتجاه قبل اتخاذ قرار.",
            "recommended_action_ar": "راجع المصدر والوجهة واربطه بالأصل أو القضية المناسبة.",
            "priority_hint": 10,
        }
    return {
        "id": "generic-wazuh-event",
        "title_ar": "تنبيه من Wazuh",
        "category_ar": "حدث جهاز",
        "evidence_type": "host",
        "explanation_ar": "حدث من Wazuh يحتاج مراجعة سياقية لمعرفة أهميته.",
        "recommended_action_ar": "راجع تفاصيل الحدث والتكرار والأصل المرتبط به.",
        "priority_hint": 1,
    }


def translate_title(event_or_title: Any, source: str = "", event_type: str = "") -> str:
    return _s(classify_detection(event_or_title, source, event_type).get("title_ar")) or raw_title(event_or_title)


def detection_view(event_or_title: Any, source: str = "", event_type: str = "", raw_fallback: str = "") -> Dict[str, Any]:
    rule = classify_detection(event_or_title, source, event_type)
    original = raw_title(event_or_title) if isinstance(event_or_title, dict) else (_s(raw_fallback) or raw_title(event_or_title))
    return {
        "dictionary_id": rule.get("id"),
        "title_ar": rule.get("title_ar") or original,
        "category_ar": rule.get("category_ar") or "حدث أمني",
        "explanation_ar": rule.get("explanation_ar") or "حدث يحتاج مراجعة سياقية.",
        "recommended_action_ar": rule.get("recommended_action_ar") or "راجع الحدث ضمن سياقه.",
        "evidence_type": rule.get("evidence_type") or "unknown",
        "mitre": rule.get("mitre"),
        "priority_hint": int(rule.get("priority_hint") or 0),
        "original_title": original,
        "display_title": rule.get("title_ar") or original,
    }
