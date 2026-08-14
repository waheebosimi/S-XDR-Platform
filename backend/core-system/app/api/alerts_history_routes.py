from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.request
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, Query

from app.history.alert_history_store import AlertHistoryStore

router = APIRouter(tags=["alerts-history"])


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name, str(default)).strip().lower()
    return value in {"1", "true", "yes", "on"}


def _safe_get(d: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = d
    for key in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
        if cur is None:
            return default
    return cur


def _indexer_base() -> str:
    return os.getenv("WAZUH_INDEXER_URL", "").rstrip("/")


def _indexer_user() -> str:
    return os.getenv("WAZUH_INDEXER_USER", "")


def _indexer_password() -> str:
    return os.getenv("WAZUH_INDEXER_PASSWORD", "")


def _indexer_verify() -> bool:
    return _bool_env("WAZUH_INDEXER_VERIFY_TLS", False)


def _ssl_context():
    if _indexer_verify():
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _indexer_request(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    base = _indexer_base()
    user = _indexer_user()
    password = _indexer_password()
    if not base or not user or not password:
        raise HTTPException(status_code=503, detail="Wazuh indexer credentials are not configured")
    auth_raw = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("utf-8")
    req = urllib.request.Request(
        f"{base}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Basic {auth_raw}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25, context=_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def _title_and_category(rule_text: str, groups: List[str]) -> tuple[str, str]:
    text = (rule_text or "").lower()
    g = {str(x).lower() for x in (groups or [])}
    if "rootcheck" in g or "rootcheck" in text or "trojaned" in text or "rootkit" in text:
        return "اشتباه ملف مخترق أو Rootkit", "تهديد عميق"
    if "syscheck" in g or "fim" in text or "integrity" in text or "file changed" in text:
        return "تغيير في سلامة الملفات", "سلامة الملفات"
    if "promisc" in g or "promiscuous" in text:
        return "تشغيل وضع مراقبة الشبكة", "شبكة / مراقبة"
    if "systemd" in text and "failure" in text:
        return "خدمة خرجت بسبب فشل", "تنبيه أمني"
    if "authentication" in text or "login" in text or "pam" in text:
        return "تنبيه تسجيل دخول", "هوية / دخول"
    return "تنبيه أمني على الجهاز", "تنبيه أمني"


def _normalize_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    src = hit.get("_source") or {}
    rule_text = _safe_get(src, "rule", "description") or src.get("full_log") or "Alert"
    groups = _safe_get(src, "rule", "groups", default=[]) or []
    title_ar, category_ar = _title_and_category(rule_text, groups)
    mitre = _safe_get(src, "rule", "mitre", "id", default=[]) or []
    if isinstance(mitre, str):
        mitre = [mitre]
    return {
        "agent": _safe_get(src, "agent", "name") or "-",
        "agent_id": _safe_get(src, "agent", "id") or "-",
        "title_ar": title_ar,
        "category_ar": category_ar,
        "rule": rule_text,
        "severity": _safe_get(src, "rule", "level") or 0,
        "groups": groups,
        "event_timestamp": src.get("@timestamp") or src.get("timestamp"),
        "host": _safe_get(src, "agent", "name") or _safe_get(src, "manager", "name") or "-",
        "mitre": mitre,
        "location": src.get("location") or "-",
        "count": 1,
        "raw": src,
    }


@router.get("/alerts/history")
def alerts_history(
    q: str = Query(""),
    asset: str = Query(""),
    source: str = Query("all"),
    event_type: str = Query("all"),
    record_class: str = Query("all"),
    include_telemetry: bool = Query(False),
    severity_gte: int = Query(0, ge=0, le=10),
    start: str = Query(""),
    end: str = Query(""),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Dict[str, Any]:
    data = AlertHistoryStore().query(
        start=start or None,
        end=end or None,
        asset=asset,
        source=source,
        event_type=event_type,
        record_class=record_class,
        include_telemetry=include_telemetry,
        severity_gte=severity_gte,
        q=q,
        limit=limit,
        offset=offset,
    )
    data["mode"] = "persistent_jsonl"
    data["note_ar"] = "هذا سجل دائم من S-XDR. يتم إخفاء Telemetry الشبكة افتراضيًا لتقليل الضجيج."
    return data


@router.get("/alerts/history/summary")
def alerts_history_summary(days: int = Query(7, ge=1, le=90)) -> Dict[str, Any]:
    return AlertHistoryStore().summary(days=days)


@router.get("/assets/{asset}/alerts/history")
def asset_alerts_history(
    asset: str,
    q: str = Query(""),
    source: str = Query("all"),
    include_telemetry: bool = Query(True),
    severity_gte: int = Query(0, ge=0, le=10),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Dict[str, Any]:
    return AlertHistoryStore().query(asset=asset, q=q, source=source, include_telemetry=include_telemetry, severity_gte=severity_gte, limit=limit, offset=offset)


@router.get("/wazuh/alerts/history")
def wazuh_alerts_history(
    q: str = Query("", description="free text query"),
    agent: str = Query("all"),
    severity: str = Query("all"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    must: List[Dict[str, Any]] = []
    filters: List[Dict[str, Any]] = []
    if agent and agent != "all":
        filters.append({"term": {"agent.name.keyword": agent}})
    if severity and severity != "all":
        try:
            sev = int(severity)
            filters.append({"range": {"rule.level": {"gte": sev}}})
        except Exception:
            pass
    if q.strip():
        must.append({"simple_query_string": {"query": q, "fields": ["rule.description^3", "full_log^2", "agent.name^2", "rule.groups", "location"], "default_operator": "and"}})
    payload = {
        "from": offset,
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": ["@timestamp", "agent.name", "agent.id", "manager.name", "rule.description", "rule.level", "rule.groups", "rule.mitre.id", "full_log", "location", "data"],
        "query": {"bool": {"must": must, "filter": filters}},
    }
    result = _indexer_request("/wazuh-alerts-*/_search", payload)
    hits = ((result.get("hits") or {}).get("hits")) or []
    total_obj = ((result.get("hits") or {}).get("total")) or {}
    total = total_obj.get("value") if isinstance(total_obj, dict) else len(hits)
    alerts = [_normalize_hit(hit) for hit in hits]
    return {"alerts": alerts, "total": total, "offset": offset, "limit": limit}
