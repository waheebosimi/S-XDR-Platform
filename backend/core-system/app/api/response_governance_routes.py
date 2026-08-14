from __future__ import annotations

from typing import Any, Dict, List

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.auth_deps import actor_from_user, require_permission
from app.response.action_runner import ActionRunner
from app.response.actions_store import ResponseActionsStore
from app.response.explain import explain_decision
from app.response.governance_store import ResponseGovernanceStore, WatchlistStore
from app.services import ServiceContext

router = APIRouter(prefix="/response/decisions", tags=["response-governance"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()




def _safe_ip(value: str) -> str:
    raw = str(value or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except Exception:
        raise HTTPException(status_code=400, detail="block_ip requires a valid IP address")
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise HTTPException(status_code=400, detail="refusing to block loopback/unspecified/multicast IP")
    return raw


def _agent_candidates_from_decision(decision: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    meta = decision.get("metadata") if isinstance(decision.get("metadata"), dict) else {}
    evidence = decision.get("evidence") if isinstance(decision.get("evidence"), list) else []

    for v in [
        decision.get("agent_id"),
        decision.get("agent"),
        decision.get("asset"),
        meta.get("agent_id"),
        meta.get("agent"),
        meta.get("asset"),
    ]:
        if v:
            out.append(str(v))

    if str(decision.get("target_type") or "").lower() == "agent" and decision.get("target_value"):
        out.append(str(decision.get("target_value")))

    for ev in evidence[:20]:
        if not isinstance(ev, dict):
            continue
        agent = ev.get("agent")
        if isinstance(agent, dict):
            for k in ("id", "name"):
                if agent.get(k):
                    out.append(str(agent.get(k)))
        elif agent:
            out.append(str(agent))
        for k in ("agent_id", "agent_name", "asset", "host", "hostname"):
            if ev.get(k):
                out.append(str(ev.get(k)))

    # stable unique order
    seen = set()
    clean: List[str] = []
    for x in out:
        x = x.strip()
        if x and x not in seen:
            seen.add(x)
            clean.append(x)
    return clean


def _wazuh_agents() -> Dict[str, Any]:
    from app.operations.stabilizer_engine import wazuh_token, urllib_json

    auth = wazuh_token()
    if not auth.get("ok"):
        return {"ok": False, "error": auth.get("error"), "url": auth.get("url")}
    url = auth["url"].rstrip("/") + "/agents?limit=500"
    res = urllib_json("GET", url, token=auth["token"], verify_tls=auth.get("verify_tls", False), timeout=6.0)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error"), "status": res.get("status"), "url": url}
    data = res.get("data") if isinstance(res.get("data"), dict) else {}
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    rows = payload.get("affected_items") if isinstance(payload, dict) else []
    return {"ok": True, "items": rows if isinstance(rows, list) else [], "url": auth.get("url"), "token": auth.get("token"), "verify_tls": auth.get("verify_tls", False)}


def _resolve_wazuh_agent_id(decision: Dict[str, Any]) -> Dict[str, Any]:
    agents = _wazuh_agents()
    if not agents.get("ok"):
        return agents

    wanted = [x.lower() for x in _agent_candidates_from_decision(decision)]
    items = agents.get("items") or []

    # Prefer an explicit match by id, name, or IP.
    for a in items:
        if not isinstance(a, dict):
            continue
        values = [str(a.get("id") or "").lower(), str(a.get("name") or "").lower(), str(a.get("ip") or "").lower()]
        if any(w and w in values for w in wanted):
            return {"ok": True, "agent_id": str(a.get("id")), "agent": a, "auth": agents}

    # Demo-safe fallback: first active non-manager agent.
    for a in items:
        if not isinstance(a, dict):
            continue
        if str(a.get("status") or "").lower() == "active" and str(a.get("id") or "") != "000":
            return {"ok": True, "agent_id": str(a.get("id")), "agent": a, "auth": agents, "fallback": "first-active-non-manager"}

    return {"ok": False, "error": "no_active_agent_found", "items": items[:5]}


def _run_wazuh_firewall_drop(decision: Dict[str, Any], ip: str) -> Dict[str, Any]:
    from app.operations.stabilizer_engine import urllib_json

    target_ip = _safe_ip(ip)
    resolved = _resolve_wazuh_agent_id(decision)
    if not resolved.get("ok"):
        return {"ok": False, "mode": "wazuh-active-response", "error": resolved.get("error"), "message_ar": "تعذر تحديد وكيل Wazuh نشط لتنفيذ الحظر."}

    auth = resolved.get("auth") or {}
    base_url = str(auth.get("url") or "").rstrip("/")
    token = str(auth.get("token") or "")
    agent_id = str(resolved.get("agent_id"))
    url = f"{base_url}/active-response?agents_list={agent_id}"

    payload = {
        "command": "!firewall-drop",
        "alert": {
            "data": {
                "srcip": target_ip
            }
        }
    }

    res = urllib_json("PUT", url, payload=payload, token=token, verify_tls=bool(auth.get("verify_tls", False)), timeout=8.0)
    if res.get("ok"):
        return {
            "ok": True,
            "mode": "wazuh-active-response",
            "command": "!firewall-drop",
            "agent_id": agent_id,
            "agent": resolved.get("agent"),
            "target_ip": target_ip,
            "api_result": res.get("data"),
            "message_ar": f"تم إرسال أمر حظر IP إلى Wazuh Active Response على الوكيل {agent_id}.",
        }

    return {
        "ok": False,
        "mode": "wazuh-active-response",
        "command": "!firewall-drop",
        "agent_id": agent_id,
        "target_ip": target_ip,
        "api_error": res.get("error"),
        "api_status": res.get("status"),
        "message_ar": "فشل إرسال أمر Wazuh Active Response.",
    }


class DecisionBody(BaseModel):
    action: str
    target_type: str = "agent"
    target_value: str
    reason: str = "manual_decision"
    actor: str = "system"
    case_id: str | None = None
    risk: str | int | None = "medium"
    evidence: list[Dict[str, Any]] = Field(default_factory=list)
    source: str = "manual"


class ActorBody(BaseModel):
    actor: str = "system"
    reason: str = ""


def _execute_decision(ctx: ServiceContext, decision: Dict[str, Any], actor: str) -> Dict[str, Any]:
    action = str(decision.get("action") or "")
    target_type = str(decision.get("target_type") or "")
    target_value = str(decision.get("target_value") or "")
    reason = str(decision.get("reason") or "manual_execute")

    action_store = ResponseActionsStore(ctx.store)
    details: Dict[str, Any] = {"decision_id": decision.get("id"), "case_id": decision.get("case_id"), "actor": actor}
    result = "success"

    if action in {"add_watchlist", "watch", "investigate_agent", "investigate_endpoint"}:
        WatchlistStore(ctx.store).add(
            target_type=target_type if target_type in {"agent", "ip", "user", "domain"} else "agent",
            target_value=target_value,
            reason=reason,
            actor=actor,
            case_id=decision.get("case_id"),
            source="response_decision",
            expires_hours=24,
        )
        kind = "add_watchlist"

    elif action == "remove_watchlist":
        WatchlistStore(ctx.store).remove_target(target_type, target_value, actor=actor, reason=reason)
        kind = "remove_watchlist"

    elif action in {"isolate_endpoint", "unisolate_endpoint", "kill_process", "stop_service"}:
        run = ActionRunner().run(action=action, target_type=target_type, target_value=target_value, metadata=decision.get("metadata") or {})
        details.update(run)
        result = "success" if run.get("ok") else "error"
        if run.get("requested") and run.get("ok"):
            result = "success"
        kind = action

    elif action in {"block_ip", "unblock_ip"}:
        kind = action
        if action == "block_ip":
            run = _run_wazuh_firewall_drop(decision, target_value)
            details.update(run)
            result = "success" if run.get("ok") else "error"
            if run.get("ok"):
                WatchlistStore(ctx.store).add(target_type="ip", target_value=target_value, reason=reason, actor=actor, case_id=decision.get("case_id"), source="wazuh_active_response", expires_hours=24)
        else:
            # Wazuh firewall-drop rollback semantics differ by platform/configuration.
            # Keep unblock governed/local until an explicit tested unblock command is configured.
            details["mode"] = "governed_unblock_request"
            details["note"] = "unblock_ip recorded locally; configure/test an explicit Wazuh unblock command before enabling active unblock."
            WatchlistStore(ctx.store).remove_target("ip", target_value, actor=actor, reason=reason)
            result = "success"

    else:
        raise HTTPException(status_code=400, detail=f"unsupported action: {action}")

    record = action_store.append(kind=kind, target=target_value, target_type=target_type, reason=reason, result=result, details=details)
    return {"result": "executed" if result == "success" else "failed", "action_record": record.model_dump() if hasattr(record, "model_dump") else dict(record), "details": details}


@router.get("")
def list_decisions(status: str | None = None, limit: int = 100, seed: bool = True, ctx: ServiceContext = Depends(get_ctx)):
    gov = ResponseGovernanceStore(ctx.store)
    if seed:
        try:
            from app.intelligence.store import IntelligenceStore
            gov.seed_from_recommendations(IntelligenceStore(ctx.store).list_recommendations(limit=20))
        except Exception:
            pass
    items = gov.list(status=status, limit=limit)
    return {"items": items, "total": len(items)}


@router.post("")
def create_decision(body: DecisionBody, ctx: ServiceContext = Depends(get_ctx)):
    try:
        item = ResponseGovernanceStore(ctx.store).create(body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "decision": item, "explanation": explain_decision(item)}


@router.get("/{decision_id}")
def get_decision(decision_id: str, ctx: ServiceContext = Depends(get_ctx)):
    item = ResponseGovernanceStore(ctx.store).get(decision_id)
    if not item:
        raise HTTPException(status_code=404, detail="decision not found")
    return {"decision": item, "explanation": explain_decision(item)}


@router.get("/{decision_id}/explain")
def explain(decision_id: str, ctx: ServiceContext = Depends(get_ctx)):
    item = ResponseGovernanceStore(ctx.store).get(decision_id)
    if not item:
        raise HTTPException(status_code=404, detail="decision not found")
    return {"decision_id": decision_id, "explanation": explain_decision(item)}


@router.post("/{decision_id}/approve")
def approve(decision_id: str, body: ActorBody, user=Depends(require_permission("approve_response")), ctx: ServiceContext = Depends(get_ctx)):
    actor = actor_from_user(user)
    item = ResponseGovernanceStore(ctx.store).update_status(decision_id, status="approved", actor=actor, reason=body.reason)
    if not item:
        try:
            from app.operations.response_executor import approve_response
            result = approve_response(decision_id, {"actor": actor, "reason": body.reason})
            if isinstance(result, dict) and result.get("ok"):
                return result
        except Exception:
            pass
        raise HTTPException(status_code=404, detail="decision not found")
    ResponseActionsStore(ctx.store).append(kind="decision_approved", target=item.get("target_value"), target_type=item.get("target_type"), reason=body.reason or item.get("reason"), result="success", details={"decision_id": decision_id, "actor": actor})
    return {"ok": True, "decision": item}


@router.post("/{decision_id}/reject")
def reject(decision_id: str, body: ActorBody, user=Depends(require_permission("approve_response")), ctx: ServiceContext = Depends(get_ctx)):
    actor = actor_from_user(user)
    item = ResponseGovernanceStore(ctx.store).update_status(decision_id, status="rejected", actor=actor, reason=body.reason)
    if not item:
        raise HTTPException(status_code=404, detail="decision not found")
    ResponseActionsStore(ctx.store).append(kind="decision_rejected", target=item.get("target_value"), target_type=item.get("target_type"), reason=body.reason or "decision_rejected", result="success", details={"decision_id": decision_id, "actor": actor})
    return {"ok": True, "decision": item}


@router.post("/{decision_id}/execute")
def execute(decision_id: str, body: ActorBody, force: bool = Query(False), user=Depends(require_permission("execute_response")), ctx: ServiceContext = Depends(get_ctx)):
    actor = actor_from_user(user)
    gov = ResponseGovernanceStore(ctx.store)
    item = gov.get(decision_id)
    if not item:
        try:
            from app.operations.response_executor import execute_response
            result = execute_response(decision_id, {"actor": actor, "reason": body.reason})
            if isinstance(result, dict) and (result.get("ok") or result.get("status") == "pending_approval"):
                return result
        except Exception:
            pass
        raise HTTPException(status_code=404, detail="decision not found")
    if item.get("approval_required") and item.get("status") != "approved" and not force:
        raise HTTPException(status_code=409, detail="approval required before execution")
    outcome = _execute_decision(ctx, item, actor=actor)
    updated = gov.update_status(decision_id, status=outcome["result"], actor=actor, reason=body.reason, details=outcome.get("details"))
    return {"ok": True, "decision": updated, "outcome": outcome}


@router.post("/{decision_id}/rollback")
def rollback(decision_id: str, body: ActorBody, user=Depends(require_permission("execute_response")), ctx: ServiceContext = Depends(get_ctx)):
    actor = actor_from_user(user)
    gov = ResponseGovernanceStore(ctx.store)
    item = gov.get(decision_id)
    if not item:
        raise HTTPException(status_code=404, detail="decision not found")
    if not item.get("rollback_supported"):
        raise HTTPException(status_code=400, detail="rollback not supported for this decision")
    reverse = None
    if item.get("action") == "add_watchlist":
        WatchlistStore(ctx.store).remove_target(str(item.get("target_type")), str(item.get("target_value")), actor=actor, reason=body.reason or "rollback")
        reverse = "remove_watchlist"
    elif item.get("action") == "isolate_endpoint":
        run = ActionRunner().run(action="unisolate_endpoint", target_type=str(item.get("target_type")), target_value=str(item.get("target_value")), metadata={"rollback_of": decision_id})
        reverse = "unisolate_endpoint"
        ResponseActionsStore(ctx.store).append(kind=reverse, target=item.get("target_value"), target_type=item.get("target_type"), reason=body.reason or "rollback", result="success" if run.get("ok") else "error", details={"decision_id": decision_id, "actor": actor, **run})
    else:
        reverse = "rollback_recorded"
    updated = gov.update_status(decision_id, status="rolled_back", actor=actor, reason=body.reason or "rollback", details={"reverse_action": reverse})
    return {"ok": True, "decision": updated, "reverse_action": reverse}
