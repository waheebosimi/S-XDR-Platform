from __future__ import annotations
import json
from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query
from app.services import ServiceContext

router = APIRouter(tags=["demo-scenarios"])

def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _key(ctx: ServiceContext, scenario_id: str) -> str:
    return ctx.store.key(f"demo:scenario:{scenario_id}")

def _build_hybrid_case(agent: str) -> Dict[str, Any]:
    now = utc_now()
    case_id = "demo-hybrid-case"
    return {
        "id": case_id,
        "created_at": now,
        "updated_at": now,
        "case": {
            "id": case_id,
            "title_ar": "قضية هجينة تجريبية: نشاط شبكة مشبوه مع مؤشر على الجهاز",
            "summary_ar": "قضية عرض توضح ربط إنذار شبكي من Suricata مع مؤشر سلوكي على الجهاز من Wazuh ضمن تحقيق واحد.",
            "target_type": "agent",
            "target_value": agent,
            "risk_level": "critical",
            "confidence": 0.97,
            "status": "open",
            "sources": ["wazuh", "suricata"],
            "created_at": now,
            "updated_at": now,
            "evidence": [
                {
                    "title_ar": "مؤشر سلوكي على الجهاز",
                    "rule": "Host-based anomaly detection event (rootcheck).",
                    "count": 2,
                    "max_severity": 7,
                    "last_seen": now,
                    "sources": ["wazuh"],
                    "events": [
                        {"source": "wazuh", "source_type": "host", "event_timestamp": now, "rule": "Host-based anomaly detection event (rootcheck).", "title_ar": "مؤشر سلوكي على الجهاز"}
                    ],
                },
                {
                    "title_ar": "اتصال شبكي مشبوه إلى خارج الشبكة",
                    "rule": "Suricata ET MALWARE Suspicious outbound connection",
                    "count": 1,
                    "max_severity": 9,
                    "last_seen": now,
                    "sources": ["suricata"],
                    "events": [
                        {"source": "suricata", "source_type": "network", "event_timestamp": now, "rule": "ET MALWARE Suspicious outbound connection", "title_ar": "اتصال شبكي مشبوه إلى خارج الشبكة", "src_ip": "10.42.0.10", "dest_ip": "198.51.100.25", "dest_port": 443}
                    ],
                },
                {
                    "title_ar": "ترابط مشترك بين الجهاز والشبكة",
                    "rule": "Correlated endpoint + network evidence",
                    "count": 1,
                    "max_severity": 10,
                    "last_seen": now,
                    "sources": ["wazuh", "suricata"],
                    "events": [
                        {"source": "wazuh", "source_type": "host", "event_timestamp": now, "rule": "Process anomaly on endpoint", "title_ar": "شذوذ عملية محلية"},
                        {"source": "suricata", "source_type": "network", "event_timestamp": now, "rule": "Outbound C2-like HTTPS connection", "title_ar": "اتصال C2 محتمل", "dest_ip": "198.51.100.25", "dest_port": 443},
                    ],
                },
            ],
        },
        "recommendation": {
            "id": "demo-hybrid-rec",
            "case_id": case_id,
            "action": "isolate_endpoint",
            "target_type": "agent",
            "target_value": agent,
            "risk": "critical",
            "confidence": 0.97,
            "source": "sxdr_demo",
            "title_ar": "عزل الجهاز مؤقتًا والتحقيق في الاتصال الشبكي",
            "rationale_ar": "تم ربط دليل شبكي عالي الخطورة مع مؤشر سلوكي على الجهاز نفسه، لذا العزل المؤقت هو الإجراء الأكثر أمانًا في وضع العرض.",
            "mode": "manual",
            "created_at": now,
        },
        "pending": {
            "id": "demo-hybrid-pending",
            "action": "isolate_endpoint",
            "target_type": "agent",
            "target_value": agent,
            "risk": "critical",
            "mode": "manual",
            "status": "pending",
            "reason": "قضية هجينة تجريبية: عزل الجهاز للتحقق من النشاط المشترك بين الجهاز والشبكة.",
            "source": "sxdr_demo",
            "recommendation_id": "demo-hybrid-rec",
            "incident_id": case_id,
            "created_at": now,
        },
        "runtime": {
            "memory": {"total": 16118628, "free": 10200432, "usage": 36.71},
            "processes": [
                {"pid": 2099, "name": "python", "user": "ping", "state": "R"},
                {"pid": 1185, "name": "dockerd", "user": "root", "state": "S"},
                {"pid": 2106, "name": "redis-server", "user": "redis", "state": "S"},
            ],
            "services": ["dockerd", "redis-server", "NetworkManager", "suricata"],
            "ports": [
                {"protocol": "tcp", "local_port": 443, "process": "docker-proxy"},
                {"protocol": "udp", "local_port": 514, "process": "docker-proxy"},
                {"protocol": "tcp", "local_port": 1514, "process": "docker-proxy"},
            ],
            "files": [],
        },
    }

@router.post("/demo/scenarios/hybrid-case")
def create_hybrid_case(agent: str = Query("my-computer"), ctx: ServiceContext = Depends(get_ctx)):
    scenario = _build_hybrid_case(agent)
    ctx.store.r.set(_key(ctx, scenario["id"]), json.dumps(scenario, ensure_ascii=False))
    return {"ok": True, "scenario": scenario}

@router.get("/demo/scenarios")
def list_scenarios(ctx: ServiceContext = Depends(get_ctx)):
    prefix = _key(ctx, "")
    keys = ctx.store.r.keys(f"{prefix}*")
    items: List[Dict[str, Any]] = []
    for key in keys:
        raw = ctx.store.r.get(key)
        if not raw:
            continue
        try:
            items.append(json.loads(raw))
        except Exception:
            continue
    items.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
    return {"items": items, "total": len(items)}

@router.get("/demo/scenarios/{scenario_id}")
def get_scenario(scenario_id: str, ctx: ServiceContext = Depends(get_ctx)):
    raw = ctx.store.r.get(_key(ctx, scenario_id))
    if not raw:
        return {"item": None}
    try:
        return {"item": json.loads(raw)}
    except Exception:
        return {"item": None}

@router.delete("/demo/scenarios/{scenario_id}")
def delete_scenario(scenario_id: str, ctx: ServiceContext = Depends(get_ctx)):
    deleted = ctx.store.r.delete(_key(ctx, scenario_id))
    return {"ok": True, "deleted": int(deleted)}
