from __future__ import annotations

from typing import Any, Dict, List
import os
import re

POLICY_VERSION = "sxdr.policy.v1"

NOISE_DOMAINS = {
    "connectivity-check.ubuntu.com",
    "telemetry.nextjs.org",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "www.gstatic.com",
    "lh3.google.com",
    "clients6.google.com",
    "anonymous.ads.brave.com",
}

SECURITY_KEYWORDS = {
    "promiscuous": ("critical_signal", 85, "وضع التقاط الشبكة Promiscuous Mode"),
    "sniff": ("critical_signal", 85, "سلوك التقاط أو مراقبة حركة الشبكة"),
    "rootcheck": ("critical_signal", 82, "مؤشر Rootcheck أو شذوذ عميق على الجهاز"),
    "rootkit": ("critical_signal", 88, "مؤشر Rootkit"),
    "authentication failure": ("security_signal", 70, "فشل مصادقة على الجهاز"),
    "failed password": ("security_signal", 70, "محاولة دخول فاشلة"),
    "sudo": ("security_context", 55, "تنفيذ صلاحيات مرتفعة"),
    "apparmor denied": ("security_context", 50, "منع صلاحية بواسطة AppArmor"),
    "out of memory": ("operational_signal", 70, "ضغط ذاكرة يؤثر على الاستقرار"),
    "service exited": ("operational_signal", 55, "فشل خدمة تشغيلية"),
    "systemd": ("operational_signal", 50, "حدث متعلق بالخدمات"),
    "s-xdr test": ("critical_signal", 90, "إشارة اختبار S-XDR مقصودة"),
}

CLASS_ORDER = {
    "critical_signal": 5,
    "security_signal": 4,
    "operational_signal": 3,
    "security_context": 2,
    "network_telemetry": 1,
    "noise": 0,
    "unknown": 0,
}

def _s(v: Any, default: str = "") -> str:
    if v is None:
        return default
    return str(v)

def _n(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default

def _lower(v: Any) -> str:
    return _s(v).strip().lower()

def _domain_from_event(ev: Dict[str, Any]) -> str:
    for key in ("domain", "dns_query", "query"):
        val = _lower(ev.get(key))
        if val:
            return val

    rule = _lower(ev.get("rule") or ev.get("rule.name") or ev.get("alert"))
    m = re.search(r"dns query:\s*([^ ]+)", rule)
    if m:
        return m.group(1).strip().strip(".").lower()

    can = ev.get("canonical") if isinstance(ev.get("canonical"), dict) else {}
    net = can.get("network") if isinstance(can.get("network"), dict) else {}
    val = _lower(net.get("domain"))
    return val

def _source(ev: Dict[str, Any]) -> str:
    return _lower(ev.get("source"))

def _rule(ev: Dict[str, Any]) -> str:
    return _lower(ev.get("rule") or ev.get("rule.name") or ev.get("original_rule") or ev.get("alert") or ev.get("title_ar"))

def _event_type(ev: Dict[str, Any]) -> str:
    return _lower(ev.get("event_type") or ev.get("event.type"))

def _severity(ev: Dict[str, Any]) -> int:
    return max(0, min(_n(ev.get("severity"), 0), 10))

def _mitre_count(ev: Dict[str, Any]) -> int:
    mitre = ev.get("mitre")
    if isinstance(mitre, list):
        return len([x for x in mitre if isinstance(x, dict)])
    can = ev.get("canonical") if isinstance(ev.get("canonical"), dict) else {}
    cm = can.get("mitre")
    if isinstance(cm, list):
        return len([x for x in cm if isinstance(x, dict)])
    return 0

def classify_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    src = _source(ev)
    rule = _rule(ev)
    et = _event_type(ev)
    sev = _severity(ev)
    domain = _domain_from_event(ev)

    factors: List[str] = []
    classification = "unknown"
    base_signal = 0
    base_noise = 20
    reason_ar = "لم يتم العثور على مؤشرات كافية لتصعيد الحدث."

    # Network telemetry/noise handling.
    if src == "suricata" and et in {"dns", "http", "tls", "flow", "netflow"}:
        classification = "network_telemetry"
        base_signal = 0
        base_noise = 70
        reason_ar = "تم تصنيف الحدث كحركة شبكة سياقية لأنه من نوع telemetry ولا يحمل توقيع تهديد مباشر."

        if domain in NOISE_DOMAINS:
            classification = "noise"
            base_signal = 0
            base_noise = 95
            factors.append(f"domain_noise:{domain}")
            reason_ar = f"تم تقليل أهمية الحدث لأنه استعلام شبكة شائع أو منخفض القيمة: {domain}."

    # Keyword-based security classification.
    for kw, (cls, score, ar_reason) in SECURITY_KEYWORDS.items():
        if kw in rule:
            classification = cls
            base_signal = max(base_signal, score)
            base_noise = min(base_noise, 10)
            factors.append(f"keyword:{kw}")
            reason_ar = f"تم اعتبار الحدث إشارة مهمة لأنه يرتبط بـ {ar_reason}."
            break

    # Severity-based fallback.
    if classification in {"unknown", "network_telemetry"}:
        if src == "wazuh" and sev >= 8:
            classification = "critical_signal"
            base_signal = max(base_signal, 80)
            base_noise = min(base_noise, 10)
            factors.append("wazuh_high_severity")
            reason_ar = "تم اعتبار الحدث إشارة حرجة لأنه صادر من Wazuh بدرجة شدة مرتفعة."
        elif src == "wazuh" and sev >= 5:
            classification = "security_signal"
            base_signal = max(base_signal, 60)
            base_noise = min(base_noise, 20)
            factors.append("wazuh_medium_severity")
            reason_ar = "تم اعتبار الحدث إشارة أمنية لأنه صادر من Wazuh بدرجة متوسطة أو أعلى."
        elif src == "suricata" and sev >= 7:
            classification = "security_signal"
            base_signal = max(base_signal, 65)
            base_noise = min(base_noise, 20)
            factors.append("suricata_high_severity")
            reason_ar = "تم اعتبار الحدث إشارة شبكية مهمة بسبب شدة Suricata المرتفعة."

    mitre_bonus = 10 if _mitre_count(ev) else 0
    if mitre_bonus:
        factors.append("mitre_mapped")

    source_bonus = 10 if src == "wazuh" else 6 if src == "suricata" else 0
    severity_bonus = sev * 5
    signal_component = max(base_signal, _n(ev.get("signal_score"), 0))
    noise_component = max(base_noise, _n(ev.get("noise_score"), 0))

    risk = 0
    risk += severity_bonus
    risk += source_bonus
    risk += min(signal_component, 100) // 2
    risk += mitre_bonus
    risk -= min(noise_component, 100) // 3

    risk = max(0, min(100, risk))

    if classification == "critical_signal":
        risk = max(risk, 75)
    elif classification == "security_signal":
        risk = max(risk, 55)
    elif classification == "noise":
        risk = min(risk, 15)

    if risk >= 85:
        level = "critical"
    elif risk >= 70:
        level = "high"
    elif risk >= 45:
        level = "medium"
    elif risk >= 20:
        level = "low"
    else:
        level = "informational"

    if classification == "noise":
        decision = "suppress"
    elif risk >= 70:
        decision = "promote"
    elif risk >= 45:
        decision = "context"
    else:
        decision = "observe"

    if not factors:
        factors.append("baseline_policy")

    return {
        "policy_version": POLICY_VERSION,
        "classification": classification,
        "risk_score": risk,
        "risk_level": level,
        "risk_factors": factors,
        "policy_decision": decision,
        "explanation_ar": reason_ar,
        "signal_score": max(_n(ev.get("signal_score"), 0), signal_component),
        "noise_score": max(_n(ev.get("noise_score"), 0), noise_component),
        "signal_reason": reason_ar,
    }

def enrich_legacy_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(ev, dict):
        return ev

    if _lower(os.getenv("SXDR_POLICY_ENGINE", "true")) in {"0", "false", "no", "off"}:
        return ev

    enriched = dict(ev)
    result = classify_event(enriched)
    enriched.update(result)
    return enriched
