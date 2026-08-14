from __future__ import annotations

import json
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.auth_deps import actor_from_user, require_permission
from app.cases.state_store import CaseStateStore
from app.realtime.event_bus import LiveEventBus
from app.response.action_runner import ActionRunner
from app.services import ServiceContext

router = APIRouter(tags=["response-apply"])


class ApplyActionBody(BaseModel):
    action: str
    target_type: str
    target_value: str
    reason: str = ""
    metadata: Dict[str, Any] = {}


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_json_list(ctx: ServiceContext, key: str) -> List[Dict[str, Any]]:
    raw = ctx.store.r.get(ctx.store.key(key))
    if not raw:
        return []
    try:
        items = json.loads(raw)
        if isinstance(items, list):
            return items
    except Exception:
        pass
    return []


def _save_json_list(ctx: ServiceContext, key: str, items: List[Dict[str, Any]]) -> None:
    ctx.store.r.set(ctx.store.key(key), json.dumps(items, ensure_ascii=False))


def _append_action(
    ctx: ServiceContext,
    *,
    kind: str,
    target: str,
    target_type: str,
    reason: str,
    result: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item = {
        "id": str(uuid.uuid4()),
        "kind": kind,
        "target": target,
        "target_type": target_type,
        "reason": reason,
        "result": result,
        "details": details or {},
        "created_at": _now(),
    }
    items = _load_json_list(ctx, "response:actions")
    items.insert(0, item)
    _save_json_list(ctx, "response:actions", items[:500])
    return item


def _set_add(ctx: ServiceContext, key: str, value: str) -> None:
    ctx.store.r.sadd(ctx.store.key(key), value)


def _set_remove(ctx: ServiceContext, key: str, value: str) -> None:
    ctx.store.r.srem(ctx.store.key(key), value)


def _queue_history_append(ctx: ServiceContext, body: ApplyActionBody, status: str) -> None:
    items = _load_json_list(ctx, "decision:history")
    items.insert(0, {
        "id": str(uuid.uuid4()),
        "action": body.action,
        "target_type": body.target_type,
        "target_value": body.target_value,
        "risk": "high",
        "mode": "manual",
        "status": status,
        "reason": body.reason or "manual_apply",
        "source": "sxdr",
        "recommendation_id": None,
        "incident_id": None,
        "created_at": _now(),
    })
    _save_json_list(ctx, "decision:history", items[:500])


def _run_firewall(command: str, ip: str) -> Dict[str, Any]:
    try:
        proc = subprocess.run(
            ["/usr/local/bin/sxdr-fw", command, ip],
            capture_output=True,
            text=True,
            timeout=10,
        )
        ok = proc.returncode == 0
        return {
            "ok": ok,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "returncode": proc.returncode,
        }
    except Exception as exc:
        return {"ok": False, "stdout": "", "stderr": str(exc), "returncode": 1}


@router.post("/response/recommendation/apply")
def apply_recommendation(
    body: ApplyActionBody,
    user=Depends(require_permission("execute_response")),
    ctx: ServiceContext = Depends(get_ctx),
):
    actor = actor_from_user(user)
    action = str(body.action or "").lower()
    target_type = str(body.target_type or "").lower()
    target_value = str(body.target_value or "").strip()

    if not action or not target_type or not target_value:
        raise HTTPException(status_code=400, detail="missing required action fields")

    bus = LiveEventBus(ctx.store)
    state_store = CaseStateStore(ctx.store)

    details: Dict[str, Any] = {"actor": actor}
    result = "success"
    kind = action

    if action == "add_watchlist":
        if target_type == "agent":
            _set_add(ctx, "watchlist:agents", target_value)
            kind = "add_watchlist_agent"
        elif target_type == "ip":
            _set_add(ctx, "watchlist:ips", target_value)
            kind = "add_watchlist_ip"
        else:
            raise HTTPException(status_code=400, detail="unsupported target type for add_watchlist")

    elif action == "remove_watchlist":
        if target_type == "agent":
            _set_remove(ctx, "watchlist:agents", target_value)
            kind = "remove_watchlist_agent"
        elif target_type == "ip":
            _set_remove(ctx, "watchlist:ips", target_value)
            kind = "remove_watchlist_ip"
        else:
            raise HTTPException(status_code=400, detail="unsupported target type for remove_watchlist")

    elif action == "block_ip":
        if target_type != "ip":
            raise HTTPException(status_code=400, detail="block_ip requires ip target")
        fw = _run_firewall("block", target_value)
        details.update(fw)
        result = "success" if fw.get("ok") else "failed"
        kind = "block_ip"
        if fw.get("ok"):
            _set_add(ctx, "watchlist:ips", target_value)

    elif action == "unblock_ip":
        if target_type != "ip":
            raise HTTPException(status_code=400, detail="unblock_ip requires ip target")
        fw = _run_firewall("unblock", target_value)
        details.update(fw)
        result = "success" if fw.get("ok") else "failed"
        kind = "unblock_ip"
        if fw.get("ok"):
            _set_remove(ctx, "watchlist:ips", target_value)

    elif action in {"isolate_endpoint", "unisolate_endpoint", "stop_service", "kill_process"}:
        if target_type != "agent":
            raise HTTPException(status_code=400, detail=f"{action} requires agent target")
        runner = ActionRunner()
        run_result = runner.run(action=action, target_type=target_type, target_value=target_value, metadata=body.metadata or {})
        details.update(run_result)
        result = "success" if run_result.get("ok") else "failed"
        if run_result.get("requested") and run_result.get("ok"):
            result = "requested"
        kind = action

    else:
        raise HTTPException(status_code=400, detail=f"unsupported action: {action}")

    action_item = _append_action(
        ctx,
        kind=kind,
        target=target_value,
        target_type=target_type,
        reason=body.reason or "manual_apply",
        result=result,
        details=details,
    )

    _queue_history_append(ctx, body, result)

    case_id = body.metadata.get("case_id") if isinstance(body.metadata, dict) else None
    if case_id:
        state_store.append_activity(
            str(case_id),
            kind="response_action_applied",
            reason=body.reason or action,
            details={
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "result": result,
                "actor": actor,
                "metadata": body.metadata or {},
            },
        )

    bus.publish("response_action_applied", {
        "action": action,
        "target_type": target_type,
        "target_value": target_value,
        "result": result,
        "case_id": case_id,
    })

    return {
        "ok": result in {"success", "requested"},
        "result": result,
        "action": action_item,
    }
