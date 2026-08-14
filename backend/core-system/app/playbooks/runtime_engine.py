from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.rules.runtime_engine import evaluate_asset

PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "hybrid_compromise_triage": {
        "id": "hybrid_compromise_triage",
        "title_ar": "تحقيق اختراق هجين",
        "risk": "high",
        "requires_approval": True,
        "steps": [
            "ثبّت هوية الأصل وراجع IP history.",
            "راجع أدلة Wazuh عالية الخطورة مثل Rootcheck أو تغير المنافذ.",
            "راجع أدلة Suricata لنفس الأصل وميّز الاختبار من النشاط الضار.",
            "ضع الأصل في المراقبة أو أبقه فيها أثناء جمع الأدلة.",
            "اطلب موافقة العزل إذا زادت الخطورة أو ظهرت حركة خارجية مشبوهة.",
            "ولّد تقرير قضية يتضمن أدلة الجهاز والشبكة والقرارات.",
        ],
        "safe_actions": ["add_watchlist", "collect_evidence", "prepare_case_report"],
        "guarded_actions": ["isolate_endpoint", "block_ip"],
    },
    "exposed_service_review": {
        "id": "exposed_service_review",
        "title_ar": "مراجعة تغير سطح الهجوم",
        "risk": "medium",
        "requires_approval": False,
        "steps": [
            "حدد المنفذ والخدمة المالكة للتغيير.",
            "قارن التغيير مع زمن فحص الشبكة أو تغييرات النظام.",
            "راجع هل توجد اتصالات خارجية أو محاولات استغلال.",
            "حدّث القضية أو التقرير إذا كان التغيير غير مصرح.",
        ],
        "safe_actions": ["collect_evidence", "add_note", "prepare_asset_report"],
        "guarded_actions": ["block_ip"],
    },
    "agent_visibility_restore": {
        "id": "agent_visibility_restore",
        "title_ar": "استعادة رؤية وكيل Wazuh",
        "risk": "medium",
        "requires_approval": False,
        "steps": [
            "تحقق من حالة Wazuh Agent والاتصال بالمدير.",
            "راجع آخر وقت ظهور للأصل.",
            "قارن الانقطاع مع نشاط الشبكة من Suricata.",
            "لا تغلق القضية حتى تعود الرؤية أو تثبت سبب الانقطاع.",
        ],
        "safe_actions": ["check_agent", "collect_evidence", "add_watchlist"],
        "guarded_actions": [],
    },
    "network_activity_triage": {
        "id": "network_activity_triage",
        "title_ar": "فرز نشاط شبكة مرتفع",
        "risk": "medium",
        "requires_approval": False,
        "steps": [
            "راجع أعلى IPs خارجية وDNS/HTTP/TLS المتكرر.",
            "صنّف النشاط: اختبار، ضجيج، أو مؤشر تهديد.",
            "اربط النشاط بأصل أو قضية إذا كان داخليًا.",
            "اقترح حظر IP فقط بعد التأكد من الضرر وعدم كونه خدمة شرعية.",
        ],
        "safe_actions": ["review_network", "identity_review", "prepare_asset_report"],
        "guarded_actions": ["block_ip"],
    },
    "host_alert_triage": {
        "id": "host_alert_triage",
        "title_ar": "فرز تنبيه جهاز عالي الخطورة",
        "risk": "medium",
        "requires_approval": False,
        "steps": [
            "راجع تفاصيل التنبيه والقاعدة الأصلية.",
            "ابحث عن أدلة شبكة لنفس الأصل.",
            "افتح أو حدّث قضية إذا تكرر النمط.",
            "ضع الأصل تحت المراقبة عند الحاجة.",
        ],
        "safe_actions": ["hunt_network_evidence", "add_watchlist", "prepare_asset_report"],
        "guarded_actions": ["isolate_endpoint"],
    },
}


def recommend_playbooks(asset: Optional[str] = None, case_id: Optional[str] = None) -> Dict[str, Any]:
    evaluation = evaluate_asset(asset=asset, include_telemetry=False)
    recommended: List[Dict[str, Any]] = []
    seen = set()
    for match in evaluation.get("matches", []):
        hint = match.get("playbook_hint") or "host_alert_triage"
        pb = dict(PLAYBOOKS.get(hint, PLAYBOOKS["host_alert_triage"]))
        pb["match"] = match
        pb["case_id"] = case_id
        pb["asset"] = match.get("asset") or asset
        pb["why_ar"] = match.get("reason_ar")
        if pb["id"] not in seen:
            recommended.append(pb)
            seen.add(pb["id"])
    if not recommended:
        pb = dict(PLAYBOOKS["host_alert_triage"])
        pb["asset"] = asset
        pb["case_id"] = case_id
        pb["why_ar"] = "لا توجد قاعدة قوية مطابقة حاليًا؛ استخدم فرزًا يدويًا خفيفًا."
        recommended.append(pb)
    return {
        "type": "playbook_recommendations",
        "asset": asset,
        "case_id": case_id,
        "items": recommended,
        "total": len(recommended),
    }


def dry_run_playbook(playbook_id: str, asset: Optional[str] = None, case_id: Optional[str] = None, actor: str = "admin") -> Dict[str, Any]:
    pb = PLAYBOOKS.get(playbook_id)
    if not pb:
        return {"ok": False, "error": "playbook_not_found", "playbook_id": playbook_id}
    return {
        "ok": True,
        "mode": "dry_run",
        "actor": actor,
        "asset": asset,
        "case_id": case_id,
        "playbook": pb,
        "note_ar": "هذا تشغيل تجريبي لا ينفذ إجراءات خطرة. التنفيذ الحقيقي يجب أن يمر عبر قرارات وموافقات الاستجابة.",
        "planned_actions": [
            {"action": a, "safety": "safe", "requires_approval": False} for a in pb.get("safe_actions", [])
        ] + [
            {"action": a, "safety": "guarded", "requires_approval": True} for a in pb.get("guarded_actions", [])
        ],
    }
