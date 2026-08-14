from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import ipaddress
import json

from fastapi import APIRouter, Query

router = APIRouter(tags=["sxdr-intelligence"])


def _history_dirs() -> List[Path]:
    return [
        Path("/app/data/alert_history"),
        Path("app/data/alert_history"),
        Path("data/alert_history"),
    ]


def _iter_history(days: int = 7) -> List[Dict[str, Any]]:
    now = datetime.now(timezone.utc)
    min_day = (now - timedelta(days=max(1, days))).date()
    rows: List[Dict[str, Any]] = []

    for base in _history_dirs():
        if not base.exists():
            continue
        for fp in sorted(base.glob("alerts-*.jsonl")):
            try:
                day_text = fp.stem.replace("alerts-", "")
                day = datetime.fromisoformat(day_text).date()
                if day < min_day:
                    continue
            except Exception:
                pass
            try:
                with fp.open("r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                rows.append(obj)
                        except Exception:
                            continue
            except Exception:
                continue
    return rows


def _s(v: Any, default: str = "") -> str:
    if v is None:
        return default
    return str(v)


def _n(v: Any) -> int:
    try:
        return int(float(v))
    except Exception:
        return 0


def _asset_of(r: Dict[str, Any]) -> str:
    return _s(
        r.get("asset")
        or r.get("agent")
        or r.get("host")
        or r.get("target")
        or r.get("dest_ip")
        or r.get("src_ip")
        or "unknown"
    )


def _rule_of(r: Dict[str, Any]) -> str:
    return _s(
        r.get("rule")
        or r.get("title")
        or r.get("title_ar")
        or r.get("event_type")
        or "unknown"
    )


def _source_of(r: Dict[str, Any]) -> str:
    return _s(r.get("source") or r.get("provider") or "unknown").lower()


def _record_class(r: Dict[str, Any]) -> str:
    return _s(r.get("record_class") or r.get("type") or "")


def _is_telemetry(r: Dict[str, Any]) -> bool:
    rc = _record_class(r).lower()
    event_type = _s(r.get("event_type")).lower()
    return rc == "network_telemetry" or event_type in {"dns", "flow", "tls", "http"}


def _is_security(r: Dict[str, Any]) -> bool:
    if _is_telemetry(r):
        return False
    if _n(r.get("severity")) >= 5:
        return True
    rc = _record_class(r).lower()
    event_type = _s(r.get("event_type")).lower()
    return "alert" in rc or event_type == "alert"


def _external_ips(rows: List[Dict[str, Any]]) -> List[str]:
    ips: List[str] = []
    for r in rows:
        for key in ("src_ip", "dest_ip", "ip"):
            val = r.get(key)
            if not val:
                continue
            try:
                ip = ipaddress.ip_address(str(val))
                if not ip.is_private and not ip.is_loopback and not ip.is_multicast:
                    ips.append(str(ip))
            except Exception:
                continue
    return ips


def _filter_rows(asset: Optional[str] = None, include_telemetry: bool = True, days: int = 7) -> List[Dict[str, Any]]:
    rows = _iter_history(days=days)
    if asset:
        a = asset.lower()
        rows = [
            r for r in rows
            if a in _asset_of(r).lower()
            or a in _s(r.get("src_ip")).lower()
            or a in _s(r.get("dest_ip")).lower()
            or a in _s(r.get("agent")).lower()
            or a in _s(r.get("host")).lower()
        ]
    if not include_telemetry:
        rows = [r for r in rows if not _is_telemetry(r)]
    return rows


def _evaluate_rules(asset: Optional[str] = None) -> Dict[str, Any]:
    rows = _filter_rows(asset=asset, include_telemetry=False, days=7)
    by_asset: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_asset.setdefault(_asset_of(r), []).append(r)

    matches: List[Dict[str, Any]] = []
    for a, items in by_asset.items():
        wazuh = [r for r in items if _source_of(r) == "wazuh"]
        suricata = [r for r in items if _source_of(r) == "suricata"]
        high_host = [
            r for r in wazuh
            if _n(r.get("severity")) >= 7
            or any(x in _rule_of(r).lower() for x in ["rootcheck", "rootkit", "promiscuous", "apparmor"])
        ]
        network_alerts = [r for r in suricata if _is_security(r)]

        if high_host and network_alerts:
            matches.append({
                "id": "hybrid-compromise-candidate",
                "title_ar": "اشتباه اختراق هجين على الأصل",
                "severity": 8,
                "asset": a,
                "confidence": 90,
                "reason_ar": "توجد مؤشرات قوية على الجهاز مع نشاط شبكة منسوب لنفس الأصل؛ هذا يرفع ثقة التحقيق ويحوّل الحالة إلى XDR Hybrid.",
                "recommended_action_ar": "اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة.",
                "evidence_count": len(high_host) + len(network_alerts),
                "sources": ["suricata", "wazuh"],
                "playbook_hint": "hybrid_compromise_triage",
            })

        if wazuh and suricata:
            matches.append({
                "id": "blind-spot-network-activity",
                "title_ar": "فقدان رؤية Wazuh مع استمرار نشاط الشبكة",
                "severity": 7,
                "asset": a,
                "confidence": 72,
                "reason_ar": "توجد مؤشرات جهاز مع استمرار نشاط الشبكة؛ يجب عدم اعتبار غياب بعض تنبيهات الجهاز دليل سلامة.",
                "recommended_action_ar": "تحقق من اتصال الوكيل وقارن الانقطاع مع نشاط الشبكة من Suricata.",
                "evidence_count": len(wazuh) + len(suricata),
                "sources": ["suricata", "wazuh"],
                "playbook_hint": "agent_visibility_restore",
            })

        if len(network_alerts) >= 10:
            matches.append({
                "id": "network-alert-burst",
                "title_ar": "تكرار مرتفع لتنبيهات شبكة على الأصل",
                "severity": 6,
                "asset": a,
                "confidence": 65,
                "reason_ar": "توجد كمية مرتفعة من تنبيهات الشبكة المنسوبة للأصل خلال نافذة التحليل.",
                "recommended_action_ar": "راجع أكثر المصادر الخارجية تكرارًا وقرر هل هي اختبار أو نشاط مشبوه.",
                "evidence_count": len(network_alerts),
                "sources": ["suricata"],
                "playbook_hint": "network_activity_triage",
            })

    return {
        "type": "rules_evaluation",
        "asset": asset,
        "total_records": len(rows),
        "matches": matches,
        "summary": {
            "assets": len(by_asset),
            "matches": len(matches),
            "top_assets": [{"value": k, "count": len(v)} for k, v in sorted(by_asset.items(), key=lambda kv: len(kv[1]), reverse=True)[:10]],
        },
    }


def _playbook_for_match(match: Dict[str, Any]) -> Dict[str, Any]:
    hint = match.get("playbook_hint")
    if hint == "hybrid_compromise_triage":
        return {
            "id": "hybrid_compromise_triage",
            "title_ar": "تحقيق اختراق هجين",
            "risk": "high",
            "requires_approval": True,
            "steps": [
                "ثبت هوية الأصل وراجع IP history.",
                "راجع أدلة Wazuh عالية الخطورة مثل Rootcheck أو تغير المنافذ.",
                "راجع أدلة Suricata لنفس الأصل وميّز الاختبار من النشاط الضار.",
                "ضع الأصل في المراقبة أثناء جمع الأدلة.",
                "اطلب موافقة العزل إذا زادت الخطورة.",
                "ولّد تقرير قضية يتضمن أدلة الجهاز والشبكة والقرارات.",
            ],
            "safe_actions": ["add_watchlist", "collect_evidence", "prepare_case_report"],
            "guarded_actions": ["isolate_endpoint", "block_ip"],
        }
    if hint == "agent_visibility_restore":
        return {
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
        }
    return {
        "id": "network_activity_triage",
        "title_ar": "فرز نشاط شبكة مرتفع",
        "risk": "medium",
        "requires_approval": False,
        "steps": [
            "راجع أعلى IPs خارجية وDNS/HTTP/TLS المتكرر.",
            "صنّف النشاط: اختبار، ضجيج، أو مؤشر تهديد.",
            "اربط النشاط بأصل أو قضية إذا كان داخليًا.",
            "اقترح حظر IP فقط بعد التأكد من الضرر.",
        ],
        "safe_actions": ["review_network", "identity_review", "prepare_asset_report"],
        "guarded_actions": ["block_ip"],
    }


@router.get("/intelligence-overview")
@router.get("/intelligence/overview")
def intelligence_overview(days: int = Query(7, ge=1, le=30)) -> Dict[str, Any]:
    rows = _iter_history(days=days)
    security_rows = [r for r in rows if _is_security(r)]
    assets = Counter(_asset_of(r) for r in rows)
    rules = Counter(_rule_of(r) for r in security_rows)
    sources = Counter(_source_of(r) for r in rows)
    external = Counter(_external_ips(rows))
    return {
        "type": "intelligence_overview",
        "metrics": {
            "security_records": len(security_rows),
            "all_records": len(rows),
            "assets": len(assets),
            "wazuh": sources.get("wazuh", 0),
            "suricata": sources.get("suricata", 0),
        },
        "top_assets": [{"value": k, "count": v} for k, v in assets.most_common(10)],
        "top_rules": [{"value": k, "count": v} for k, v in rules.most_common(10)],
        "top_external_ips": [{"ip": k, "count": v} for k, v in external.most_common(10)],
    }


@router.get("/rules-evaluate")
@router.get("/rules/evaluate")
def rules_evaluate(asset: Optional[str] = None) -> Dict[str, Any]:
    return _evaluate_rules(asset=asset)


@router.get("/playbooks-recommend")
@router.get("/playbooks/recommend")
def playbooks_recommend(asset: Optional[str] = None, case_id: Optional[str] = None) -> Dict[str, Any]:
    evaluation = _evaluate_rules(asset=asset)
    items: List[Dict[str, Any]] = []
    for match in evaluation.get("matches", []):
        pb = _playbook_for_match(match)
        pb["match"] = match
        pb["asset"] = match.get("asset") or asset
        pb["case_id"] = case_id
        pb["why_ar"] = match.get("reason_ar")
        items.append(pb)
    if not items:
        items.append({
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
            "asset": asset,
            "case_id": case_id,
            "why_ar": "لا توجد قاعدة قوية مطابقة حاليًا؛ استخدم فرزًا يدويًا خفيفًا.",
        })
    return {"type": "playbook_recommendations", "asset": asset, "case_id": case_id, "items": items, "total": len(items)}


@router.get("/intelligence-assets/{asset}")
@router.get("/intelligence/assets/{asset}")
def intelligence_asset(asset: str) -> Dict[str, Any]:
    rows = _filter_rows(asset=asset, include_telemetry=True, days=7)
    rules = Counter(_rule_of(r) for r in rows)
    sources = Counter(_source_of(r) for r in rows)
    classes = Counter(_record_class(r) or "unknown" for r in rows)
    external = Counter(_external_ips(rows))
    evaluation = _evaluate_rules(asset=asset)
    playbooks = playbooks_recommend(asset=asset).get("items", [])
    return {
        "type": "asset_enrichment",
        "asset": asset,
        "metrics": {
            "events": len(rows),
            "wazuh_events": sources.get("wazuh", 0),
            "suricata_events": sources.get("suricata", 0),
            "security_relevant": len([r for r in rows if _is_security(r)]),
            "telemetry": len([r for r in rows if _is_telemetry(r)]),
            "external_ips": len(external),
        },
        "top_rules": [{"value": k, "count": v} for k, v in rules.most_common(10)],
        "top_sources": [{"value": k, "count": v} for k, v in sources.most_common(10)],
        "top_record_classes": [{"value": k, "count": v} for k, v in classes.most_common(10)],
        "top_external_ips": [{"ip": k, "count": v} for k, v in external.most_common(10)],
        "rules": evaluation.get("matches", []),
        "playbooks": playbooks,
        "recommendation_ar": "راجع القواعد المطابقة وابدأ بالـ Playbook الأعلى خطورة.",
    }


@router.post("/playbooks-dry-run")
@router.post("/playbooks/dry-run")
def playbook_dry_run(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {"ok": True, "mode": "dry_run", "received": payload, "message_ar": "تمت محاكاة تنفيذ Playbook بدون تنفيذ أوامر فعلية."}
