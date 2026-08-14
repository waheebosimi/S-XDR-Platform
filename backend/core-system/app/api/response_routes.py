from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.api.auth_deps import actor_from_user, require_permission
from app.services import ServiceContext
from app.response.actions_store import ResponseActionsStore
from app.response.models import (
    ActionsResponse,
    RecommendationResponse,
    WatchlistAddRequest,
    WatchlistAddAgentRequest,
    WatchlistResponse,
    WatchlistAgentsResponse,
    ApplyRecommendationRequest,
    ApplyRecommendationResponse,
    BuildQueueFromRecommendationRequest,
    Recommendation,
)
from app.response.recommendations import build_recommendations_from_events
from app.response.guards import is_public_ipv4, is_in_protected_cidrs, is_protected_agent
from app.response.firewall_executor import block_ip as fw_block_ip, unblock_ip as fw_unblock_ip
from app.response.queue_store import ResponseQueueStore
from app.response.queue_builder import ResponseQueueBuilder
from app.response.queue_models import ResponseQueueResponse

router = APIRouter(prefix="/response", tags=["response"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _norm(v: str | None) -> str:
    return (v or "").strip().lower()


def _action_matches(item, *, target: str | None = None, target_type: str | None = None, result: str | None = None):
    if target and _norm(getattr(item, "target", None)) != _norm(target):
        return False
    if target_type and _norm(getattr(item, "target_type", None)) != _norm(target_type):
        return False
    if result and _norm(getattr(item, "result", None)) != _norm(result):
        return False
    return True


def _queue_matches(item, *, target: str | None = None, target_type: str | None = None, status: str | None = None):
    if target and _norm(getattr(item, "target_value", None)) != _norm(target):
        return False
    if target_type and _norm(getattr(item, "target_type", None)) != _norm(target_type):
        return False
    if status and _norm(getattr(item, "status", None)) != _norm(status):
        return False
    return True


def _execute_supported_action(item, q: ResponseQueueStore, store: ResponseActionsStore):
    action = item.action
    target_type = item.target_type
    target_value = item.target_value

    if action == "add_watchlist" and target_type == "agent":
        if not target_value:
            raise HTTPException(status_code=400, detail="missing target_value")

        store.add_watchlist_agent(target_value)
        store.append(
            kind="queue_execute",
            target=target_value,
            target_type="agent",
            reason=item.reason,
            result="success",
            details={"action": action},
        )

    elif action == "add_watchlist" and target_type == "ip":
        if not target_value:
            raise HTTPException(status_code=400, detail="missing target_value")

        store.add_watchlist_ip(target_value)
        store.append(
            kind="queue_execute",
            target=target_value,
            target_type="ip",
            reason=item.reason,
            result="success",
            details={"action": action},
        )

    elif action == "remove_watchlist" and target_type == "agent":
        if not target_value:
            raise HTTPException(status_code=400, detail="missing target_value")

        store.remove_watchlist_agent(target_value)
        store.append(
            kind="queue_execute",
            target=target_value,
            target_type="agent",
            reason=item.reason,
            result="success",
            details={"action": action},
        )

    elif action == "remove_watchlist" and target_type == "ip":
        if not target_value:
            raise HTTPException(status_code=400, detail="missing target_value")

        store.remove_watchlist_ip(target_value)
        store.append(
            kind="queue_execute",
            target=target_value,
            target_type="ip",
            reason=item.reason,
            result="success",
            details={"action": action},
        )

    else:
        store.append(
            kind="queue_execute",
            target=target_value,
            target_type=target_type,
            reason=item.reason,
            result="denied",
            details={"deny_reason": "unsupported_queue_action", "action": action},
        )
        raise HTTPException(status_code=400, detail="unsupported queue action")

    executed = q.mark_executed(item.id)
    if not executed:
        raise HTTPException(status_code=500, detail="failed to update queue item status")

    return executed


@router.get("/recommendations/latest", response_model=RecommendationResponse)
def latest_recommendations(limit_events: int = 20, ctx: ServiceContext = Depends(get_ctx)):
    wazuh_events = ctx.store.get_latest("wazuh")[: max(0, limit_events)]
    recs = build_recommendations_from_events(wazuh_events)
    return {"recommendations": recs, "total": len(recs)}


@router.post("/queue/build", response_model=ResponseQueueResponse)
def build_response_queue(limit_events: int = 20, _user=Depends(require_permission("execute_response")), ctx: ServiceContext = Depends(get_ctx)):
    wazuh_events = ctx.store.get_latest("wazuh")[: max(0, limit_events)]
    recs = build_recommendations_from_events(wazuh_events)

    builder = ResponseQueueBuilder(ctx.store)
    items = builder.build_from_recommendations(recs)
    return {"items": items, "total": len(items)}


@router.post("/queue/build-one", response_model=ResponseQueueResponse)
def build_one_queue_item(
    payload: BuildQueueFromRecommendationRequest,
    _user=Depends(require_permission("execute_response")),
    ctx: ServiceContext = Depends(get_ctx),
):
    rec = Recommendation(
        id=payload.recommendation_id or f"manual-{payload.action}-{payload.target_type}-{payload.target_value or 'none'}",
        action=payload.action,
        target_type=payload.target_type,
        target_value=payload.target_value,
        source=payload.source,
        risk=payload.risk,
        reason=payload.reason,
        executable=True,
        event_type=None,
        rule=None,
        severity=None,
        agent=payload.target_value if payload.target_type == "agent" else None,
        src_ip=payload.target_value if payload.target_type == "ip" else None,
    )

    builder = ResponseQueueBuilder(ctx.store)
    items = builder.build_from_recommendations([rec])
    return {"items": items, "total": len(items)}


@router.get("/queue/pending", response_model=ResponseQueueResponse)
def list_pending_queue(
    limit: int = 50,
    target: str | None = None,
    target_type: str | None = None,
    status: str | None = None,
    ctx: ServiceContext = Depends(get_ctx),
):
    q = ResponseQueueStore(ctx.store)
    items = q.list_pending(limit=max(limit, 200) if (target or target_type or status) else limit)
    if target or target_type or status:
        items = [it for it in items if _queue_matches(it, target=target, target_type=target_type, status=status)]
    return {"items": items[:limit], "total": len(items[:limit])}


@router.get("/queue/history", response_model=ResponseQueueResponse)
def list_queue_history(
    limit: int = 50,
    target: str | None = None,
    target_type: str | None = None,
    status: str | None = None,
    ctx: ServiceContext = Depends(get_ctx),
):
    q = ResponseQueueStore(ctx.store)
    items = q.list_history(limit=max(limit, 200) if (target or target_type or status) else limit)
    if target or target_type or status:
        items = [it for it in items if _queue_matches(it, target=target, target_type=target_type, status=status)]
    return {"items": items[:limit], "total": len(items[:limit])}


@router.post("/queue/{item_id}/reject", response_model=ResponseQueueResponse)
def reject_queue_item(item_id: str, _user=Depends(require_permission("approve_response")), ctx: ServiceContext = Depends(get_ctx)):
    q = ResponseQueueStore(ctx.store)
    item = q.mark_rejected(item_id)
    if not item:
        raise HTTPException(status_code=404, detail="queue item not found")
    return {"items": [item], "total": 1}


@router.post("/queue/{item_id}/execute", response_model=ResponseQueueResponse)
def execute_queue_item(item_id: str, _user=Depends(require_permission("execute_response")), ctx: ServiceContext = Depends(get_ctx)):
    q = ResponseQueueStore(ctx.store)
    store = ResponseActionsStore(ctx.store)

    item = q.get_pending(item_id)
    if not item:
        raise HTTPException(status_code=404, detail="queue item not found")

    if item.status != "pending":
        raise HTTPException(status_code=400, detail="queue item not pending")

    executed = _execute_supported_action(item, q, store)
    return {"items": [executed], "total": 1}


@router.post("/queue/execute-auto", response_model=ResponseQueueResponse)
def execute_auto_queue_items(_user=Depends(require_permission("execute_response")), ctx: ServiceContext = Depends(get_ctx)):
    q = ResponseQueueStore(ctx.store)
    store = ResponseActionsStore(ctx.store)

    pending_items = q.list_pending(limit=200)
    executed_items = []

    for item in pending_items:
        if item.mode != "auto":
            continue
        if item.status != "pending":
            continue

        try:
            done = _execute_supported_action(item, q, store)
            if done:
                executed_items.append(done)
        except Exception as e:
            store.append(
                kind="queue_execute_auto",
                target=item.target_value,
                target_type=item.target_type,
                reason=item.reason,
                result="error",
                details={"action": item.action, "error": str(e)},
            )

    return {"items": executed_items, "total": len(executed_items)}


@router.get("/actions", response_model=ActionsResponse)
def list_actions(
    limit: int = 50,
    target: str | None = None,
    target_type: str | None = None,
    result: str | None = None,
    ctx: ServiceContext = Depends(get_ctx),
):
    store = ResponseActionsStore(ctx.store)
    items = store.list(limit=max(limit, 300) if (target or target_type or result) else limit)
    if target or target_type or result:
        items = [it for it in items if _action_matches(it, target=target, target_type=target_type, result=result)]
    return {"actions": items[:limit], "total": len(items[:limit])}


@router.post("/watchlist/ip", response_model=WatchlistResponse)
def add_watchlist_ip(payload: WatchlistAddRequest, _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    ip = payload.ip.strip()
    store = ResponseActionsStore(ctx.store)

    if not is_public_ipv4(ip):
        store.append(
            kind="add_watchlist_ip",
            target=ip,
            target_type="ip",
            reason=payload.reason,
            result="denied",
            details={"deny_reason": "not_public_ipv4"},
        )
        raise HTTPException(status_code=400, detail="only public IPv4 addresses are allowed")

    if is_in_protected_cidrs(ip):
        store.append(
            kind="add_watchlist_ip",
            target=ip,
            target_type="ip",
            reason=payload.reason,
            result="denied",
            details={"deny_reason": "protected_cidr"},
        )
        raise HTTPException(status_code=400, detail="IP is inside protected CIDRs")

    store.add_watchlist_ip(ip)
    store.append(
        kind="add_watchlist_ip",
        target=ip,
        target_type="ip",
        reason=payload.reason,
        result="success",
        details={},
    )
    ips = store.list_watchlist_ips()
    return {"ips": ips, "total": len(ips)}


@router.delete("/watchlist/ip/{ip}", response_model=WatchlistResponse)
def remove_watchlist_ip(ip: str, _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    store = ResponseActionsStore(ctx.store)
    store.remove_watchlist_ip(ip)
    store.append(
        kind="remove_watchlist_ip",
        target=ip,
        target_type="ip",
        reason="manual_remove",
        result="success",
        details={},
    )
    ips = store.list_watchlist_ips()
    return {"ips": ips, "total": len(ips)}


@router.get("/watchlist/ips", response_model=WatchlistResponse)
def list_watchlist_ips(ctx: ServiceContext = Depends(get_ctx)):
    store = ResponseActionsStore(ctx.store)
    ips = store.list_watchlist_ips()
    return {"ips": ips, "total": len(ips)}


@router.post("/watchlist/agent", response_model=WatchlistAgentsResponse)
def add_watchlist_agent(payload: WatchlistAddAgentRequest, _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    agent = payload.agent.strip()
    store = ResponseActionsStore(ctx.store)

    if not agent:
        store.append(
            kind="add_watchlist_agent",
            target=agent,
            target_type="agent",
            reason=payload.reason,
            result="denied",
            details={"deny_reason": "empty_agent"},
        )
        raise HTTPException(status_code=400, detail="agent name is required")

    protected = is_protected_agent(agent)

    store.add_watchlist_agent(agent)
    store.append(
        kind="add_watchlist_agent",
        target=agent,
        target_type="agent",
        reason=payload.reason,
        result="success",
        details={"protected_agent": protected},
    )
    agents = store.list_watchlist_agents()
    return {"agents": agents, "total": len(agents)}


@router.delete("/watchlist/agent/{agent}", response_model=WatchlistAgentsResponse)
def remove_watchlist_agent(agent: str, _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    store = ResponseActionsStore(ctx.store)
    store.remove_watchlist_agent(agent)
    store.append(
        kind="remove_watchlist_agent",
        target=agent,
        target_type="agent",
        reason="manual_remove",
        result="success",
        details={},
    )
    agents = store.list_watchlist_agents()
    return {"agents": agents, "total": len(agents)}


@router.get("/watchlist/agents", response_model=WatchlistAgentsResponse)
def list_watchlist_agents(ctx: ServiceContext = Depends(get_ctx)):
    store = ResponseActionsStore(ctx.store)
    agents = store.list_watchlist_agents()
    return {"agents": agents, "total": len(agents)}


@router.post("/recommendation/apply", response_model=ApplyRecommendationResponse)
def apply_recommendation(
    payload: ApplyRecommendationRequest,
    user=Depends(require_permission("execute_response")),
    ctx: ServiceContext = Depends(get_ctx),
):
    store = ResponseActionsStore(ctx.store)
    actor = actor_from_user(user)

    def details_with_actor(details: dict) -> dict:
        return {**details, "actor": actor}

    action = payload.action
    target_type = payload.target_type
    target_value = (payload.target_value or "").strip()

    if action == "add_watchlist" and target_type == "ip":
        if not target_value:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "empty_target"}),
            )
            raise HTTPException(status_code=400, detail="target_value is required")

        if not is_public_ipv4(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "not_public_ipv4", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "only public IPv4 addresses are allowed",
            }

        if is_in_protected_cidrs(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "protected_cidr", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "IP is inside protected CIDRs",
            }

        store.add_watchlist_ip(target_value)
        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="ip",
            reason=payload.reason,
            result="success",
            details=details_with_actor({"action": action}),
        )
        return {
            "status": "applied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": "watchlist IP recommendation applied successfully",
        }

    if action == "remove_watchlist" and target_type == "ip":
        if not target_value:
            raise HTTPException(status_code=400, detail="target_value is required")

        store.remove_watchlist_ip(target_value)
        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="ip",
            reason=payload.reason,
            result="success",
            details=details_with_actor({"action": action}),
        )
        return {
            "status": "applied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": "watchlist IP removed successfully",
        }

    if action == "add_watchlist" and target_type == "agent":
        if not target_value:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="agent",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "empty_target"}),
            )
            raise HTTPException(status_code=400, detail="target_value is required")

        protected = is_protected_agent(target_value)

        store.add_watchlist_agent(target_value)
        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="agent",
            reason=payload.reason,
            result="success",
            details=details_with_actor({"action": action, "protected_agent": protected}),
        )
        return {
            "status": "applied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": "watchlist agent recommendation applied successfully",
        }

    if action == "remove_watchlist" and target_type == "agent":
        if not target_value:
            raise HTTPException(status_code=400, detail="target_value is required")

        store.remove_watchlist_agent(target_value)
        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="agent",
            reason=payload.reason,
            result="success",
            details=details_with_actor({"action": action}),
        )
        return {
            "status": "applied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": "watchlist agent removed successfully",
        }

    if action == "block_ip" and target_type == "ip":
        if not target_value:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "empty_target"}),
            )
            raise HTTPException(status_code=400, detail="target_value is required")

        if not is_public_ipv4(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "not_public_ipv4", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "only public IPv4 addresses are allowed",
            }

        if is_in_protected_cidrs(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "protected_cidr", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "IP is inside protected CIDRs",
            }

        ok, msg = fw_block_ip(target_value)
        if ok:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="success",
                details=details_with_actor({"action": action, "executor_message": msg}),
            )
            return {
                "status": "applied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": msg or "IP blocked successfully",
            }

        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="ip",
            reason=payload.reason,
            result="error",
            details=details_with_actor({"action": action, "executor_message": msg}),
        )
        return {
            "status": "denied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": msg or "block operation failed",
        }

    if action == "unblock_ip" and target_type == "ip":
        if not target_value:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "empty_target"}),
            )
            raise HTTPException(status_code=400, detail="target_value is required")

        if not is_public_ipv4(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "not_public_ipv4", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "only public IPv4 addresses are allowed",
            }

        if is_in_protected_cidrs(target_value):
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="denied",
                details=details_with_actor({"deny_reason": "protected_cidr", "action": action}),
            )
            return {
                "status": "denied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": "IP is inside protected CIDRs",
            }

        ok, msg = fw_unblock_ip(target_value)
        if ok:
            store.append(
                kind="apply_recommendation",
                target=target_value,
                target_type="ip",
                reason=payload.reason,
                result="success",
                details=details_with_actor({"action": action, "executor_message": msg}),
            )
            return {
                "status": "applied",
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "message": msg or "IP unblocked successfully",
            }

        store.append(
            kind="apply_recommendation",
            target=target_value,
            target_type="ip",
            reason=payload.reason,
            result="error",
            details=details_with_actor({"action": action, "executor_message": msg}),
        )
        return {
            "status": "denied",
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "message": msg or "unblock operation failed",
        }

    store.append(
        kind="apply_recommendation",
        target=target_value,
        target_type=target_type,
        reason=payload.reason,
        result="denied",
        details=details_with_actor({"deny_reason": "unsupported_action", "action": action}),
    )
    return {
        "status": "unsupported",
        "action": action,
        "target_type": target_type,
        "target_value": target_value or None,
        "message": f"action '{action}' is not supported yet",
    }
