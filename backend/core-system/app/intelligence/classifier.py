from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import UnifiedEvent
from .suppression import (
    choose_network_primary_target,
    is_benign_startup_rule,
    is_container_overlay_rootcheck,
    is_lab_signature,
    is_low_value_operational,
)


def _txt(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _lower(value: Any) -> str:
    return _txt(value).lower()


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _pick_event_ts(ev: Dict[str, Any]) -> str:
    for key in ("event_timestamp", "timestamp", "ingested_at"):
        if _txt(ev.get(key)):
            return _txt(ev.get(key))
    return datetime.now(timezone.utc).isoformat()


def _rule_text(ev: Dict[str, Any]) -> str:
    if _txt(ev.get("rule")):
        return _txt(ev.get("rule"))
    if _txt(ev.get("alert")):
        return _txt(ev.get("alert"))
    raw = ev.get("raw") or {}
    rule = raw.get("rule") or {}
    if isinstance(rule, dict) and _txt(rule.get("description")):
        return _txt(rule.get("description"))
    alert = raw.get("alert") or {}
    if isinstance(alert, dict) and _txt(alert.get("signature")):
        return _txt(alert.get("signature"))
    return "Unknown"


def _source(ev: Dict[str, Any]) -> str:
    src = _lower(ev.get("source"))
    if src in {"wazuh", "suricata"}:
        return src
    if _txt(ev.get("event_type")) in {"dns", "http", "tls", "alert"}:
        return "suricata"
    return "wazuh"


def _target_type_and_value(ev: Dict[str, Any], source: str) -> tuple[str, str]:
    agent = _txt(ev.get("agent"))
    hostname = _txt(ev.get("hostname") or ev.get("host"))
    src_ip = _txt(ev.get("src_ip") or ev.get("source_ip"))
    dest_ip = _txt(ev.get("dest_ip"))

    if source == "suricata":
        return choose_network_primary_target(src_ip, dest_ip)

    if agent:
        return "agent", agent
    if hostname:
        return "host", hostname
    if src_ip:
        return "ip", src_ip
    if dest_ip:
        return "ip", dest_ip
    return "none", "unknown"


def _entity_key(ev: Dict[str, Any], source: str) -> str:
    target_type, target_value = _target_type_and_value(ev, source)
    return f"{target_type}:{target_value}"


def _classify_wazuh(ev: Dict[str, Any], rule: str, groups: List[str], severity: int) -> tuple[str, str, str, str]:
    r = rule.lower()
    gs = {g.lower() for g in groups}
    raw = ev.get("raw") or {}
    data = raw.get("data") or {}
    file_path = _txt(data.get("file"))
    data_title = _lower(data.get("title"))
    full_log = _lower(raw.get("full_log"))

    # suppress obvious benign start/noise
    if is_benign_startup_rule(rule):
        return "noise", "startup_noise", "بداية تشغيل معروفة", "تشغيل / نظام"

    if is_low_value_operational(rule):
        return "operational", "generic_operational", "نشاط تشغيلي", "تشغيل / نظام"

    if "authentication_failed" in gs or "user authentication failure" in r:
        return "security_relevant", "auth_failure", "محاولة تسجيل دخول فاشلة", "هوية / تسجيل دخول"

    if "promisc" in gs or "promiscuous" in r:
        return "security_critical", "promiscuous_mode", "تشغيل وضع مراقبة الشبكة", "شبكة / مراقبة"

    if "agent disconnected" in r or "agent stopped" in r:
        return "security_relevant", "agent_blindness", "الجهاز خرج من المراقبة", "توفر / مراقبة"

    if "listened ports status" in r or "netstat" in r:
        return "security_relevant", "port_exposure_change", "تغير في حالة المنافذ", "شبكة / خدمات"

    if "apparmor" in r or "selinux" in r:
        return "security_relevant", "defense_control", "رفض صلاحية بواسطة AppArmor", "حماية النظام"

    if "systemd" in r and "failure" in r:
        return "security_relevant", "service_failure", "خدمة خرجت بسبب فشل", "خدمات النظام"

    if "agent event queue is 90% full" in r:
        return "operational", "queue_pressure", "ضغط على طابور الأحداث", "تشغيل / مراقبة"

    if "usb" in gs:
        return "operational", "device_change", "تغير في أجهزة USB", "أجهزة / وسائط"

    if "sca" in gs:
        return "compliance", "compliance_drift", "ملاحظة امتثال", "امتثال / تدقيق"

    if "rootcheck" in gs:
        if is_container_overlay_rootcheck(file_path):
            return "noise", "container_overlay_noise", "أثر حاوية معروف", "ضجيج بيئة حاويات"

        if "trojaned version of file detected" in data_title or "trojaned version of file" in full_log:
            return "security_critical", "possible_rootkit", "اشتباه ملف مخترق أو Rootkit", "تهديد عميق"

        return "security_relevant", "rootcheck_anomaly", "شذوذ على الجهاز", "سلوك مشبوه"

    if severity >= 9:
        return "security_critical", "high_severity_generic", "تنبيه شديد الخطورة", "تنبيه أمني"

    if severity >= 5:
        return "security_relevant", "generic_suspicious", "تنبيه أمني على الجهاز", "تنبيه أمني"

    return "operational", "generic_operational", "نشاط تشغيلي", "تشغيل / نظام"


def _classify_suricata(ev: Dict[str, Any], rule: str, severity: int) -> tuple[str, str, str, str]:
    event_type = _lower(ev.get("event_type"))
    rule_l = rule.lower()

    if is_lab_signature(rule):
        return "noise", "lab_test_signature", "إشارة اختبار معروفة", "اختبار / ضجيج"

    if event_type == "alert":
        if severity >= 7:
            return "security_critical", "network_intrusion", "تهديد شبكي مرتفع", "شبكة / تهديد"
        if severity >= 3:
            return "security_relevant", "network_alert", "تنبيه شبكي من Suricata", "تنبيه أمني شبكي"
        return "operational", "network_observation", "إشارة شبكية عامة", "شبكة / ملاحظة"

    if event_type in {"dns", "http", "tls"}:
        if "scan" in rule_l or "suspicious" in rule_l:
            return "security_relevant", "network_recon", "استطلاع شبكي مشبوه", "شبكة / استطلاع"
        return "noise", "network_telemetry", "سياق شبكي", "سياق شبكي"

    return "noise", "network_telemetry", "سياق شبكي", "سياق شبكي"


def classify_event(ev: Dict[str, Any]) -> UnifiedEvent:
    source = _source(ev)
    event_ts = _pick_event_ts(ev)
    ingested_at = datetime.now(timezone.utc).isoformat()

    target_type, target_value = _target_type_and_value(ev, source)
    entity_key = _entity_key(ev, source)

    raw = ev.get("raw") or {}
    groups = ev.get("groups") or []
    if not groups and isinstance(raw, dict):
        rule = raw.get("rule") or {}
        if isinstance(rule, dict):
            groups = rule.get("groups") or []

    severity = _to_int(ev.get("severity"), 0)
    rule = _rule_text(ev)

    if source == "suricata":
        security_class, family, title_ar, category_ar = _classify_suricata(ev, rule, severity)
        source_type = "network"
    else:
        security_class, family, title_ar, category_ar = _classify_wazuh(ev, rule, groups, severity)
        source_type = "host"

    title_ar = _txt(ev.get("title_ar")) or title_ar
    category_ar = _txt(ev.get("category_ar")) or category_ar

    seed = "|".join(
        [
            source,
            event_ts,
            target_type,
            target_value,
            family,
            rule,
            _txt(ev.get("src_ip")),
            _txt(ev.get("dest_ip")),
        ]
    )
    event_id = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:20]

    return UnifiedEvent(
        id=event_id,
        source=source,
        event_timestamp=event_ts,
        ingested_at=ingested_at,
        target_type=target_type,
        target_value=target_value,
        entity_key=entity_key,
        agent=_txt(ev.get("agent")) or None,
        hostname=_txt(ev.get("hostname") or ev.get("host")) or None,
        src_ip=_txt(ev.get("src_ip") or ev.get("source_ip")) or None,
        dest_ip=_txt(ev.get("dest_ip")) or None,
        user=_txt(ev.get("user")) or None,
        severity=severity,
        security_class=security_class,
        family=family,
        title_ar=title_ar,
        category_ar=category_ar,
        rule=rule,
        source_type=source_type,
        raw=raw if isinstance(raw, dict) else {},
    )


def classify_events(events: List[Dict[str, Any]]) -> List[UnifiedEvent]:
    out: List[UnifiedEvent] = []
    for ev in events:
        try:
            item = classify_event(ev)
            # نحتفظ بالـnoise في الذاكرة لو أردنا، لكن pattern engine ستتجاوزها
            out.append(item)
        except Exception:
            continue
    return out