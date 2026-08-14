from __future__ import annotations

import os
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends

from app.api.auth_deps import require_user
from app.identity.resolver import build_asset_index, event_type, normalized_severity, resolve_target, source
from app.intelligence.store import IntelligenceStore
from app.response.actions_store import ResponseActionsStore
from app.services import ServiceContext

router = APIRouter(prefix="/system", tags=["system"])
_SYSTEM_HEALTH_PUBLISH: Dict[str, Any] = {"key": "", "at": 0.0}


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_state(path: str) -> Dict[str, Any]:
    exists = os.path.exists(path)
    info: Dict[str, Any] = {"path": path, "exists": exists}
    if exists:
        try:
            stat = os.stat(path)
            info.update({"size": stat.st_size, "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
        except Exception as exc:
            info["error"] = str(exc)
    return info


def quality_notes(stats: Dict[str, Any], cases: int, suricata_alerts: int, suricata_cached: int) -> List[str]:
    notes: List[str] = []
    incidents_created = int(stats.get("incidents_created") or 0)
    if incidents_created > 1000 and cases <= 5:
        notes.append("عداد incidents_created تراكمي/تشغيلي ولا يعني وجود هذا العدد من القضايا النشطة.")
    if suricata_cached > 0 and suricata_alerts == 0:
        notes.append("Suricata يستقبل حركة شبكة، لكن لا توجد أحداث alert أمنية في العينة الحالية.")
    if int(stats.get("correlated_events") or 0) > 100000:
        notes.append("عداد correlated_events يبدو تراكميًا؛ يجب الاعتماد على القضايا الحالية والتقارير المجمعة للتقييم التشغيلي.")
    return notes


@router.get("/health")
def system_health(_user=Depends(require_user), ctx: ServiceContext = Depends(get_ctx)):
    settings = ctx.settings
    redis_ok = ctx.store.ping()
    stats = ctx.store.get_stats()
    wazuh_latest = ctx.store.get_latest("wazuh")
    suricata_latest = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_latest, suricata_latest)
    intel = IntelligenceStore(ctx.store)
    actions_store = ResponseActionsStore(ctx.store)
    actions = actions_store.list(limit=50)
    suricata_file = file_state(settings.suricata_eve_path)

    suricata_types = Counter(event_type(x) for x in suricata_latest)
    wazuh_types = Counter(event_type(x) for x in wazuh_latest)
    suricata_alerts = int(suricata_types.get("alert", 0))
    cases_count = len(intel.list_cases(limit=500))
    recommendations_count = len(intel.list_recommendations(limit=500))
    patterns_count = len(intel.list_patterns(limit=500))
    top_assets_counter = Counter(resolve_target(x, asset_index) for x in (wazuh_latest + suricata_latest))

    status = "healthy" if redis_ok else "degraded"
    if not wazuh_latest and not suricata_latest:
        status = "degraded"

    payload = {
        "status": status,
        "generated_at": now_iso(),
        "core_api": {"ok": True, "status": status},
        "core_worker": {
            "ok": bool(stats),
            "read_only": True,
            "reason_ar": "حالة العامل تستنتج من عدادات Redis ولا يتم التحكم بها من هنا.",
        },
        "redis": {"ok": redis_ok, "prefix": getattr(ctx.store, "prefix", "sxdr")},
        "connectors": {
            "wazuh": {
                "ok": bool(wazuh_latest) or bool(ctx.store.get_wazuh_cursor_sort()),
                "cached_events": len(wazuh_latest),
                "cursor_available": bool(ctx.store.get_wazuh_cursor_sort()),
                "event_types": dict(wazuh_types),
                "indexer_url": settings.wazuh_indexer_url,
                "index_pattern": settings.wazuh_index_pattern,
                "latest_alert": wazuh_latest[0] if wazuh_latest else None,
            },
            "suricata": {
                "ok": bool(suricata_latest) or bool(suricata_file.get("exists")),
                "cached_events": len(suricata_latest),
                "security_alerts": suricata_alerts,
                "background_events": max(0, len(suricata_latest) - suricata_alerts),
                "event_types": dict(suricata_types),
                "eve": suricata_file,
                "cursor_pos": ctx.store.get_suricata_pos(),
                "latest_alert": suricata_latest[0] if suricata_latest else None,
            },
        },
        "cache": {"status": "available" if stats else "unknown", "read_only": True},
        "rebuild_index": {"last_run_at": stats.get("last_rebuild_index_at") if isinstance(stats, dict) else None, "read_only": True},
        "stats": stats,
        "intelligence": {
            "patterns": patterns_count,
            "cases": cases_count,
            "recommendations": recommendations_count,
        },
        "response": {
            "recent_actions": len(actions),
            "watchlist_agents": len(actions_store.list_watchlist_agents()),
            "watchlist_ips": len(actions_store.list_watchlist_ips()),
        },
        "asset_identity": {
            "known_agents": len(asset_index.get("agent_to_ips") or {}),
            "known_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
            "top_assets": [
                {"asset": asset, "events": count}
                for asset, count in top_assets_counter.most_common(10)
                if asset not in {"unknown-target", "unknown-agent"}
            ],
        },
        "data_quality": {
            "severity_normalized": True,
            "quality_notes": quality_notes(stats, cases_count, suricata_alerts, len(suricata_latest)),
            "severity_sample": {
                "critical_or_high": len([x for x in (wazuh_latest + suricata_latest) if normalized_severity(x) >= 7]),
                "total_cached": len(wazuh_latest) + len(suricata_latest),
            },
        },
        "data_flow": [
            "Suricata EVE / Wazuh Indexer",
            "normalization",
            "Redis rolling windows",
            "asset identity resolver",
            "intelligence engine",
            "cases / recommendations / response",
            "operational APIs",
            "dashboard",
        ],
    }
    try:
        from app.realtime.event_bus import LiveEventBus
        health_key = f"{status}:{redis_ok}:{bool(wazuh_latest)}:{bool(suricata_latest)}"
        now = time.time()
        if health_key != _SYSTEM_HEALTH_PUBLISH.get("key") or now - float(_SYSTEM_HEALTH_PUBLISH.get("at") or 0) > 60:
            _SYSTEM_HEALTH_PUBLISH.update({"key": health_key, "at": now})
            LiveEventBus(ctx.store).publish("system_health_changed", {"source": "system", "summary": status, "payload": {"status": status, "redis": redis_ok}})
    except Exception:
        pass
    return payload


@router.get("/connectors")
def connectors(user=Depends(require_user), ctx: ServiceContext = Depends(get_ctx)):
    return system_health(user, ctx).get("connectors", {})
