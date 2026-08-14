from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.intelligence.data_access import normalized_records, parse_time, safe_text, top_values


@dataclass
class RuleMatch:
    id: str
    title_ar: str
    severity: int
    asset: str
    confidence: int
    reason_ar: str
    recommended_action_ar: str
    evidence_count: int
    sources: List[str]
    playbook_hint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title_ar": self.title_ar,
            "severity": self.severity,
            "asset": self.asset,
            "confidence": self.confidence,
            "reason_ar": self.reason_ar,
            "recommended_action_ar": self.recommended_action_ar,
            "evidence_count": self.evidence_count,
            "sources": self.sources,
            "playbook_hint": self.playbook_hint,
        }


def _contains_any(text: str, terms: List[str]) -> bool:
    t = text.lower()
    return any(term.lower() in t for term in terms)


def evaluate_asset(asset: Optional[str] = None, include_telemetry: bool = False) -> Dict[str, Any]:
    records = normalized_records(asset=asset, include_telemetry=include_telemetry)
    assets = sorted({safe_text(r.get("asset")) for r in records if safe_text(r.get("asset"))})
    matches: List[RuleMatch] = []

    for current_asset in assets:
        rows = [r for r in records if r.get("asset") == current_asset]
        if not rows:
            continue
        wazuh = [r for r in rows if safe_text(r.get("source")).lower() == "wazuh"]
        suri = [r for r in rows if safe_text(r.get("source")).lower() == "suricata"]
        high = [r for r in rows if int(r.get("severity") or 0) >= 5]
        rootish = [r for r in rows if _contains_any(safe_text(r.get("rule")) + " " + safe_text(r.get("title_ar")), ["rootcheck", "rootkit", "trojan", "ملف مخترق", "شذوذ عميق"])]
        ports = [r for r in rows if _contains_any(safe_text(r.get("rule")) + " " + safe_text(r.get("title_ar")), ["port", "ports", "netstat", "المنافذ"])]
        disconnected = [r for r in rows if _contains_any(safe_text(r.get("rule")) + " " + safe_text(r.get("title_ar")), ["disconnected", "انقطاع"])]
        security_net = [r for r in suri if safe_text(r.get("record_class")) == "security_alert" or int(r.get("severity") or 0) >= 5]

        if rootish and suri:
            matches.append(RuleMatch(
                id="hybrid-compromise-candidate",
                title_ar="اشتباه اختراق هجين على الأصل",
                severity=max(8, max(int(r.get("severity") or 0) for r in rows[:50])),
                asset=current_asset,
                confidence=90 if security_net else 75,
                reason_ar="توجد مؤشرات قوية على الجهاز مع نشاط شبكة منسوب لنفس الأصل؛ هذا يرفع ثقة التحقيق ويحوّل الحالة إلى XDR Hybrid.",
                recommended_action_ar="اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة.",
                evidence_count=len(rootish) + len(suri),
                sources=sorted({safe_text(r.get("source")) for r in rootish + suri}),
                playbook_hint="hybrid_compromise_triage",
            ))

        if ports and suri:
            matches.append(RuleMatch(
                id="exposed-service-network-followup",
                title_ar="تغير منافذ مع نشاط شبكة مرتبط",
                severity=7,
                asset=current_asset,
                confidence=78,
                reason_ar="تغيرت المنافذ المفتوحة على الأصل وتزامن معها نشاط شبكة؛ قد يدل ذلك على خدمة جديدة أو سطح هجوم متغير.",
                recommended_action_ar="راجع المنفذ والخدمة المالكة، واربط التغيير بأي فحص شبكة أو قضية نشطة.",
                evidence_count=len(ports) + len(suri),
                sources=sorted({safe_text(r.get("source")) for r in ports + suri}),
                playbook_hint="exposed_service_review",
            ))

        if disconnected and suri:
            matches.append(RuleMatch(
                id="blind-spot-network-activity",
                title_ar="فقدان رؤية Wazuh مع استمرار نشاط الشبكة",
                severity=7,
                asset=current_asset,
                confidence=72,
                reason_ar="انقطع وكيل Wazuh أو ظهرت مؤشرات فقدان رؤية، بينما ما زالت Suricata ترى نشاطًا على الأصل.",
                recommended_action_ar="تحقق من اتصال الوكيل ولا تعتبر غياب تنبيهات الجهاز دليل سلامة.",
                evidence_count=len(disconnected) + len(suri),
                sources=sorted({safe_text(r.get("source")) for r in disconnected + suri}),
                playbook_hint="agent_visibility_restore",
            ))

        if len(security_net) >= 10:
            matches.append(RuleMatch(
                id="network-alert-burst",
                title_ar="تكرار مرتفع لتنبيهات شبكة على الأصل",
                severity=6,
                asset=current_asset,
                confidence=65,
                reason_ar="توجد كمية مرتفعة من تنبيهات الشبكة المنسوبة للأصل خلال نافذة التحليل.",
                recommended_action_ar="راجع أكثر المصادر الخارجية تكرارًا وقرر هل هي اختبار أو نشاط مشبوه.",
                evidence_count=len(security_net),
                sources=["suricata"],
                playbook_hint="network_activity_triage",
            ))

        if high and not matches:
            matches.append(RuleMatch(
                id="high-severity-host-review",
                title_ar="أحداث عالية الخطورة تحتاج مراجعة",
                severity=max(int(r.get("severity") or 0) for r in high),
                asset=current_asset,
                confidence=55,
                reason_ar="توجد أحداث عالية الخطورة على الأصل حتى لو لم تكتمل علاقة هجينة بعد.",
                recommended_action_ar="راجع الأدلة وافتح أو حدّث قضية إذا تكرر النمط.",
                evidence_count=len(high),
                sources=sorted({safe_text(r.get("source")) for r in high}),
                playbook_hint="host_alert_triage",
            ))

    matches_dict = [m.to_dict() for m in sorted(matches, key=lambda m: (m.severity, m.confidence, m.evidence_count), reverse=True)]
    return {
        "type": "rules_evaluation",
        "asset": asset,
        "total_records": len(records),
        "matches": matches_dict,
        "summary": {
            "assets": len(assets),
            "matches": len(matches_dict),
            "top_assets": top_values(records, "asset", 8),
        },
    }
