from __future__ import annotations

from typing import Any, Dict, List
import ipaddress


def sxdr_text(value: Any, default: str = "") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, list):
        return ",".join(str(x) for x in value)
    return str(value)


def sxdr_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value if value is not None and value != "" else default))
    except Exception:
        return default


def _ip_obj(value: Any):
    try:
        return ipaddress.ip_address(str(value or "").strip())
    except Exception:
        return None


def is_ip(value: Any) -> bool:
    return _ip_obj(value) is not None


def is_internal_ip(value: Any) -> bool:
    ip = _ip_obj(value)
    return bool(ip and (ip.is_private or ip.is_loopback or ip.is_link_local))


def is_public_ip(value: Any) -> bool:
    ip = _ip_obj(value)
    if not ip:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


SOURCE_LABELS = {
    "wazuh": "Wazuh",
    "suricata": "Suricata",
    "sxdr": "S-XDR",
    "manual": "يدوي",
    "response_executor": "الاستجابة",
    "unknown": "غير معروف",
}

STATUS_LABELS = {
    "ready": "جاهز",
    "pending": "قيد الانتظار",
    "pending_approval": "يحتاج اعتماد",
    "approval_required": "يحتاج اعتماد",
    "approved": "معتمد",
    "executed": "منفذ",
    "failed": "فشل",
    "rejected": "مرفوض",
    "cancelled": "ملغي",
    "not_applicable": "غير متاح",
    "blocked": "محمي",
}

SAFETY_LABELS = {
    "safe": "آمن",
    "guarded": "محمي",
    "protected": "محمي",
    "dangerous": "خطير",
    "critical": "خطير",
    "unknown": "غير محدد",
}

TARGET_TYPE_LABELS = {
    "agent": "وكيل / جهاز",
    "internal_asset": "أصل داخلي",
    "internal_ip": "عنوان داخلي",
    "external_ip": "مؤشر شبكة خارجي",
    "network_observable": "مؤشر شبكة",
    "case": "قضية",
    "unknown": "غير معروف",
}

CLASSIFICATION_LABELS = {
    "critical_signal": "إشارة حرجة",
    "security_signal": "إشارة أمنية",
    "operational_signal": "تشغيلي",
    "security_context": "سياق أمني",
    "network_telemetry": "سياق شبكة",
    "network_context": "سياق شبكة",
    "lab_context": "سياق اختبار",
    "noise": "ضجيج",
    "context": "سياق",
    "signal": "إشارة",
    "security_signature": "توقيع أمني",
    "network_stream": "سلوك اتصال",
    "protocol_anomaly": "شذوذ بروتوكول",
    "network_signal": "إشارة شبكة",
    "compliance_baseline": "معيار امتثال",
    "unknown": "غير مصنف",
}

ACTIONABILITY_LABELS = {
    "case": "قضية",
    "investigate": "تحقيق",
    "follow_up": "متابعة",
    "observe": "مراقبة",
    "not_applicable": "غير متاح",
}


def source_key(value: Any) -> str:
    src = sxdr_text(value, "unknown").strip().lower()
    return src or "unknown"


def source_label(value: Any) -> str:
    return SOURCE_LABELS.get(source_key(value), sxdr_text(value, "غير معروف"))


def risk_band(score: Any) -> str:
    x = sxdr_int(score)
    if x >= 85:
        return "critical"
    if x >= 70:
        return "high"
    if x >= 45:
        return "medium"
    if x > 0:
        return "low"
    return "unknown"


def risk_label_ar(score: Any) -> str:
    return {
        "critical": "حرج",
        "high": "مرتفع",
        "medium": "متوسط",
        "low": "منخفض",
        "unknown": "غير محدد",
    }[risk_band(score)]


def normalize_status(value: Any) -> str:
    x = sxdr_text(value, "ready").strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {
        "جاهز": "ready",
        "جاهزة": "ready",
        "جاهز_للتنفيذ": "ready",
        "تم_التنفيذ": "executed",
        "منفذ": "executed",
        "منفذة": "executed",
        "تحتاج_اعتماد": "pending_approval",
        "بانتظار_الاعتماد": "pending_approval",
        "pendingapproval": "pending_approval",
        "approvalrequired": "approval_required",
    }
    return aliases.get(x, x or "ready")


def status_label_ar(value: Any) -> str:
    return STATUS_LABELS.get(normalize_status(value), sxdr_text(value, "غير محدد"))


def safety_key(value: Any) -> str:
    x = sxdr_text(value, "safe").strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {
        "آمن": "safe",
        "محمي": "guarded",
        "protected_agent": "guarded",
        "خطر": "dangerous",
    }
    return aliases.get(x, x or "safe")


def safety_label_ar(value: Any) -> str:
    return SAFETY_LABELS.get(safety_key(value), sxdr_text(value, "غير محدد"))


def detect_target_type(row: Dict[str, Any]) -> str:
    asset = sxdr_text(row.get("asset") or row.get("target") or row.get("target_value") or row.get("value"), "")
    src = source_key(row.get("source") or row.get("detection_source"))
    action = sxdr_text(row.get("action"), "").lower()
    wtype = sxdr_text(row.get("type"), "").lower()

    if wtype == "ip":
        return "external_ip" if is_public_ip(asset) else "internal_ip" if is_internal_ip(asset) else "network_observable"
    if wtype == "asset":
        return "agent" if not is_ip(asset) else "internal_ip" if is_internal_ip(asset) else "external_ip"
    if row.get("agent_id") or row.get("agentId"):
        return "agent"
    if asset and is_public_ip(asset):
        return "external_ip"
    if asset and is_internal_ip(asset):
        return "internal_ip"
    if src == "suricata":
        return "network_observable"
    if src == "wazuh" or action in {"check_agent", "run_full_scan", "isolate_endpoint"}:
        return "agent"
    if asset:
        return "internal_asset"
    return "unknown"


def target_type_label_ar(value: Any) -> str:
    return TARGET_TYPE_LABELS.get(sxdr_text(value, "unknown"), "غير معروف")


def _row_signature_text(row: Dict[str, Any]) -> str:
    parts = [
        row.get("signature"),
        row.get("rule"),
        row.get("original_rule"),
        row.get("title"),
        row.get("title_ar"),
        row.get("classification"),
        row.get("category"),
    ]
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    parts += [alert.get("signature"), alert.get("category")]
    return " ".join(sxdr_text(x) for x in parts if x).lower()


def classify_alert_key(row: Dict[str, Any]) -> str:
    existing = sxdr_text(row.get("classification") or row.get("disposition"), "").strip().lower()
    if existing and existing not in {"unknown", "-", "none"}:
        return existing

    src = source_key(row.get("source") or row.get("detection_source"))
    text = _row_signature_text(row)
    risk = sxdr_int(row.get("risk_score") or row.get("signal_score"))

    if src == "suricata":
        if any(k in text for k in ["attack_response", "attack response", "trojan", "malware", "exploit", "shell", "command and control", "c2"]):
            return "security_signature"
        if "suricata stream" in text or "retransmission" in text or "tcp.retransmission" in text:
            return "network_stream"
        if "invalid timestamp" in text or "decode" in text or "protocol" in text:
            return "protocol_anomaly"
        return "network_signal" if risk >= 70 else "network_context"

    if risk >= 85:
        return "critical_signal"
    if risk >= 70:
        return "security_signal"
    if "sca" in text or "cis " in text:
        return "compliance_baseline"
    return existing or "security_context"


def classification_label_ar(key: Any) -> str:
    k = sxdr_text(key, "unknown").lower()
    return CLASSIFICATION_LABELS.get(k, sxdr_text(key, "غير مصنف"))


def alert_actionability(row: Dict[str, Any], classification_key: str) -> str:
    if row.get("case_id") or row.get("has_case"):
        return "case"
    risk = sxdr_int(row.get("risk_score") or row.get("signal_score"))
    src = source_key(row.get("source") or row.get("detection_source"))
    if src == "suricata" and classification_key in {"network_stream", "protocol_anomaly", "network_context"} and risk < 70:
        return "follow_up"
    if classification_key in {"security_signature", "critical_signal", "security_signal", "network_signal"} or risk >= 70:
        return "investigate"
    return "observe"


def enrich_alert(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    src = source_key(out.get("source") or out.get("detection_source"))
    out["source_key"] = src
    out["source_label_ar"] = source_label(src)

    ckey = classify_alert_key(out)
    out["classification_key"] = ckey
    out["classification_label_ar"] = classification_label_ar(ckey)
    if not sxdr_text(out.get("classification")) or sxdr_text(out.get("classification")).lower() == "unknown":
        out["classification"] = ckey

    ttype = detect_target_type(out)
    out["target_type"] = ttype
    out["target_type_label_ar"] = target_type_label_ar(ttype)

    score = sxdr_int(out.get("risk_score") or out.get("signal_score"))
    out["risk_band"] = risk_band(score)
    out["risk_label_ar"] = risk_label_ar(score)

    act = alert_actionability(out, ckey)
    out["actionability"] = act
    out["actionability_label_ar"] = ACTIONABILITY_LABELS.get(act, "متابعة")

    # Display priority is used by UI/API sorting without hiding events.
    priority = score
    if ckey == "security_signature":
        priority += 25
    elif ckey in {"network_stream", "protocol_anomaly"}:
        priority -= 10
    if out.get("case_id") or out.get("has_case"):
        priority += 15
    out["display_priority"] = max(0, priority)
    return out


def _action_requires_agent(action: str) -> bool:
    return action in {"check_agent", "run_full_scan", "isolate_endpoint"}


def enrich_response_decision(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    status = normalize_status(out.get("status") or out.get("state") or out.get("decision_status"))
    safety = safety_key(out.get("safety_level") or out.get("safety") or out.get("level"))
    ttype = detect_target_type(out)
    action = sxdr_text(out.get("action") or out.get("kind"), "").lower()

    compatible = not (_action_requires_agent(action) and ttype in {"external_ip", "network_observable"})
    executed = status == "executed"
    pending_approval = status in {"pending_approval", "approval_required"}
    ready = status == "ready"

    out["status_key"] = status
    out["status_label_ar"] = status_label_ar(status)
    out["safety_key"] = safety
    out["safety_label_ar"] = safety_label_ar(safety)
    out["target_type"] = ttype
    out["target_type_label_ar"] = target_type_label_ar(ttype)
    out["is_compatible"] = compatible
    out["can_execute"] = bool(ready and compatible and safety == "safe" and not out.get("requires_approval"))
    out["can_approve"] = bool(pending_approval and compatible)
    out["can_show_proof"] = bool(executed and (out.get("result") or out.get("proof") or out.get("executed_at") or out.get("updated_at")))
    out["can_rollback"] = bool(executed and out.get("rollback_supported"))
    out["readiness_key"] = "available" if compatible else "not_applicable"
    out["readiness_label_ar"] = "متاح" if compatible else "غير متاح"
    return out


def enrich_watchlist_item(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    ttype = detect_target_type(out)
    out["target_type"] = ttype
    out["target_type_label_ar"] = target_type_label_ar(ttype)
    matched = sxdr_int(out.get("hit_count")) > 0 or sxdr_text((out.get("verification") or {}).get("result")) == "matched_recent_events"
    out["match_state"] = "matched" if matched else "no_recent_match"
    out["match_state_label_ar"] = "مطابق" if matched else "بلا تطابق"
    return out


def enrich_payload(payload: Any, kind: str = "generic") -> Any:
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)

    if kind == "alerts":
        for key in ("items", "groups"):
            if isinstance(out.get(key), list):
                out[key] = [enrich_alert(x) if isinstance(x, dict) else x for x in out[key]]
        rows = out.get("items") if isinstance(out.get("items"), list) else out.get("groups") if isinstance(out.get("groups"), list) else []
        summary = dict(out.get("summary") or {})
        summary["suricata"] = sum(1 for x in rows if isinstance(x, dict) and source_key(x.get("source")) == "suricata")
        summary["wazuh"] = sum(1 for x in rows if isinstance(x, dict) and source_key(x.get("source")) == "wazuh")
        summary["network_follow_up"] = sum(1 for x in rows if isinstance(x, dict) and x.get("actionability") == "follow_up")
        summary["security_signatures"] = sum(1 for x in rows if isinstance(x, dict) and x.get("classification_key") == "security_signature")
        summary["contract_version"] = "sxdr.ops_contract.v1"
        out["summary"] = summary
        return out

    if kind == "response":
        for key in ("items", "response", "decisions"):
            if isinstance(out.get(key), list):
                out[key] = [enrich_response_decision(x) if isinstance(x, dict) else x for x in out[key]]
        rows = out.get("items") if isinstance(out.get("items"), list) else out.get("decisions") if isinstance(out.get("decisions"), list) else []
        summary = dict(out.get("summary") or {})
        summary.update({
            "ready": sum(1 for x in rows if isinstance(x, dict) and x.get("status_key") == "ready"),
            "pending_approval": sum(1 for x in rows if isinstance(x, dict) and x.get("status_key") in {"pending_approval", "approval_required"}),
            "executed": sum(1 for x in rows if isinstance(x, dict) and x.get("status_key") == "executed"),
            "guarded": sum(1 for x in rows if isinstance(x, dict) and x.get("safety_key") == "guarded"),
            "incompatible": sum(1 for x in rows if isinstance(x, dict) and not x.get("is_compatible", True)),
            "contract_version": "sxdr.ops_contract.v1",
        })
        out["summary"] = summary
        return out

    if kind == "watchlist":
        if isinstance(out.get("items"), list):
            out["items"] = [enrich_watchlist_item(x) if isinstance(x, dict) else x for x in out["items"]]
        return out

    return out
