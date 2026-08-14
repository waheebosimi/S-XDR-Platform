from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.intelligence.data_access import external_ips, normalized_records, safe_text, top_values
from app.rules.runtime_engine import evaluate_asset
from app.playbooks.runtime_engine import recommend_playbooks


def _top_dns(records: List[Dict[str, Any]], limit: int = 8) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for r in records:
        raw = r.get("raw") if isinstance(r.get("raw"), dict) else {}
        dns = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}
        for q in dns.get("queries") or []:
            if isinstance(q, dict) and q.get("rrname"):
                name = str(q.get("rrname"))
                counts[name] = counts.get(name, 0) + 1
    return [{"domain": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]]


def _top_http(records: List[Dict[str, Any]], limit: int = 8) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for r in records:
        raw = r.get("raw") if isinstance(r.get("raw"), dict) else {}
        http = raw.get("http") if isinstance(raw.get("http"), dict) else {}
        host = safe_text(http.get("hostname") or http.get("url") or r.get("rule"))
        if host:
            counts[host] = counts.get(host, 0) + 1
    return [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:limit]]


def enrich_asset(asset: Optional[str] = None, include_telemetry: bool = True) -> Dict[str, Any]:
    records = normalized_records(asset=asset, include_telemetry=include_telemetry)
    wazuh = [r for r in records if safe_text(r.get("source")).lower() == "wazuh"]
    suri = [r for r in records if safe_text(r.get("source")).lower() == "suricata"]
    security = [r for r in records if safe_text(r.get("record_class")) in {"security_alert", "host_alert"} or int(r.get("severity") or 0) >= 5]
    telemetry = [r for r in records if safe_text(r.get("record_class")) == "network_telemetry"]
    ext = external_ips(records)
    rules = evaluate_asset(asset=asset, include_telemetry=False)
    playbooks = recommend_playbooks(asset=asset)
    return {
        "type": "asset_enrichment",
        "asset": asset,
        "metrics": {
            "events": len(records),
            "wazuh_events": len(wazuh),
            "suricata_events": len(suri),
            "security_relevant": len(security),
            "telemetry": len(telemetry),
            "external_ips": len(ext),
        },
        "top_rules": top_values(records, "rule", 10),
        "top_sources": top_values(records, "source", 5),
        "top_record_classes": top_values(records, "record_class", 8),
        "top_dns": _top_dns(records),
        "top_http": _top_http(records),
        "top_external_ips": [{"ip": k, "count": v} for k, v in list(ext.items())[:10]],
        "rules": rules.get("matches", [])[:8],
        "playbooks": playbooks.get("items", [])[:5],
        "recommendation_ar": _recommendation(records, rules.get("matches", [])),
    }


def _recommendation(records: List[Dict[str, Any]], matches: List[Dict[str, Any]]) -> str:
    if not records:
        return "لا توجد بيانات كافية لهذا الأصل في السجل الدائم حاليًا."
    if matches:
        return matches[0].get("recommended_action_ar") or "راجع القواعد المطابقة واتخذ الإجراء المناسب."
    if any(safe_text(r.get("record_class")) == "network_telemetry" for r in records):
        return "يوجد نشاط شبكة عادي/Telemetry؛ راقبه فقط ما لم يظهر تنبيه أمني أو ارتباط بقضية."
    return "راجع الأحداث الحديثة واربطها بالقضية أو الأصل إذا تكرر النمط."


def overview() -> Dict[str, Any]:
    records = normalized_records(include_telemetry=False)
    all_records = normalized_records(include_telemetry=True)
    return {
        "type": "intelligence_overview",
        "metrics": {
            "security_records": len(records),
            "all_records": len(all_records),
            "assets": len({safe_text(r.get("asset")) for r in all_records if safe_text(r.get("asset"))}),
            "wazuh": len([r for r in all_records if safe_text(r.get("source")).lower() == "wazuh"]),
            "suricata": len([r for r in all_records if safe_text(r.get("source")).lower() == "suricata"]),
        },
        "top_assets": top_values(all_records, "asset", 10),
        "top_rules": top_values(records, "rule", 10),
        "top_external_ips": [{"ip": k, "count": v} for k, v in list(external_ips(all_records).items())[:10]],
    }
