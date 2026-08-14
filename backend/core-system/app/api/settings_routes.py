from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Body, Depends, HTTPException

from app.api.auth_deps import actor_from_user, require_user

router = APIRouter(prefix="/settings", tags=["settings"])

SETTING_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "response-policy": {
        "autopilot_enabled": False,
        "safe_autopilot_enabled": False,
        "require_approval_for_guarded_actions": True,
        "require_confirmation_for_dangerous_actions": True,
        "allowed_safe_actions": ["check_agent", "collect_evidence", "add_watchlist"],
        "guarded_actions": ["run_full_scan", "block_ip"],
        "dangerous_actions": ["isolate_endpoint"],
        "default_response_actor_mode": "authenticated_user_only",
    },
    "protected-assets": {
        "items": [
            {"asset": "my-computer", "reason": "أصل محمي افتراضيًا من العزل أثناء العرض التجريبي"},
            {"asset": "localhost", "reason": "أصل محلي محمي"},
            {"asset": "wping", "reason": "أصل تجريبي محمي"},
        ],
        "prevent_isolation": True,
    },
    "risk-thresholds": {
        "case_open_threshold": 70,
        "high_risk_threshold": 75,
        "critical_risk_threshold": 90,
        "hybrid_min_host_evidence": 1,
        "hybrid_min_network_evidence": 1,
        "confidence_minimum": 60,
        "external_observable_risk_cap": 85,
    },
    "reports-evidence": {
        "evidence_zip_enabled": True,
        "evidence_zip_requires_auth": True,
        "evidence_zip_audit_enabled": True,
        "report_default_mode": "compact",
        "report_max_samples": 200,
        "include_raw_json_by_default": False,
        "print_mode_enabled": True,
    },
    "performance": {
        "alerts_default_limit": 100,
        "alerts_page_size": 60,
        "alerts_max_scan_limit": 500,
        "assets_page_size": 100,
        "reports_compact_default": True,
        "cache_ttl_seconds": 10,
        "enable_cache_warmup": False,
    },
    "notifications": {
        "enable_in_app_notifications": True,
        "notify_on_high_risk_case": True,
        "notify_on_active_response": True,
        "notify_on_connector_down": True,
        "notify_on_evidence_export": True,
    },
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _settings_dir() -> Path:
    path = Path(os.getenv("SXDR_SETTINGS_DIR", "/app/data/settings"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _audit_dir() -> Path:
    path = Path(os.getenv("SXDR_GOVERNANCE_DIR", "/app/data/governance"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path(name: str) -> Path:
    if name not in SETTING_DEFAULTS:
        raise HTTPException(status_code=404, detail="setting not found")
    return _settings_dir() / f"{name}.json"


def _read(name: str) -> Dict[str, Any]:
    default = dict(SETTING_DEFAULTS[name])
    fp = _path(name)
    if fp.exists():
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default.update(data.get("settings") if isinstance(data.get("settings"), dict) else data)
                default["_meta"] = data.get("_meta") or {}
        except Exception as exc:
            default["_read_error"] = str(exc)
    default.setdefault("_meta", {"source": "defaults", "read_only": False})
    return default


def _write(name: str, settings: Dict[str, Any], actor: str) -> Dict[str, Any]:
    current = _read(name)
    patch = {k: v for k, v in (settings or {}).items() if not str(k).startswith("_")}
    current.update(patch)
    current["_meta"] = {"source": "backend-file", "updated_at": _now(), "updated_by": actor, "read_only": False}
    _path(name).write_text(json.dumps({"settings": current, "_meta": current["_meta"]}, ensure_ascii=False, indent=2), encoding="utf-8")
    append_audit("settings.change", actor=actor, target=name, target_type="setting", result="success", details={"changed_keys": sorted(patch.keys())})
    _publish_event("settings_updated", {"id": name, "source": "settings", "summary": f"settings updated: {name}", "payload": {"name": name, "changed_keys": sorted(patch.keys())}})
    return current


def _publish_event(kind: str, payload: Dict[str, Any]) -> None:
    try:
        from app.main import get_context
        from app.realtime.event_bus import LiveEventBus
        LiveEventBus(get_context().store).publish(kind, payload)
    except Exception:
        pass


def append_audit(action: str, *, actor: str, target: str = "", target_type: str = "", result: str = "success", details: Dict[str, Any] | None = None, case_id: str = "", severity: str = "low") -> None:
    row = {
        "time": _now(),
        "actor": actor,
        "action": action,
        "target": target,
        "target_type": target_type,
        "result": result,
        "case_id": case_id,
        "source": "settings",
        "severity": severity,
        "details": details or {},
    }
    fp = _audit_dir() / "audit_events.jsonl"
    with fp.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    _publish_event("audit_event_created", {
        "id": f"{action}:{target}:{row['time']}",
        "source": row["source"],
        "case_id": case_id,
        "summary": action,
        "payload": row,
    })


def _can_manage(user: Dict[str, Any]) -> bool:
    return str(user.get("role") or "") == "admin" or "manage_settings" in set(user.get("permissions") or [])


def _require_manage_settings(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    if not _can_manage(user):
        raise HTTPException(status_code=403, detail="permission denied")
    return user


def _setting_routes(name: str):
    async def get_setting(_user: Dict[str, Any] = Depends(require_user)):
        data = _read(name)
        return {"ok": True, "name": name, "settings": data, "read_only": False}

    async def patch_setting(body: Dict[str, Any] = Body(default_factory=dict), user: Dict[str, Any] = Depends(_require_manage_settings)):
        settings = body.get("settings") if isinstance(body.get("settings"), dict) else body
        data = _write(name, settings, actor_from_user(user))
        return {"ok": True, "name": name, "settings": data}

    router.add_api_route(f"/{name}", get_setting, methods=["GET"])
    router.add_api_route(f"/{name}", patch_setting, methods=["PATCH"])


for _name in SETTING_DEFAULTS:
    _setting_routes(_name)


@router.get("/integrations-status")
def integrations_status(_user: Dict[str, Any] = Depends(require_user)):
    return {
        "ok": True,
        "read_only": True,
        "reason_ar": "حالة التكاملات تقرأ من مسار صحة النظام ولا تعدل من صفحة الإعدادات.",
        "items": [
            {"id": "core_api", "label_ar": "Core API", "source": "/system/health"},
            {"id": "redis", "label_ar": "Redis", "source": "/system/health"},
            {"id": "wazuh", "label_ar": "Wazuh", "source": "/system/health"},
            {"id": "suricata", "label_ar": "Suricata", "source": "/system/health"},
        ],
    }
