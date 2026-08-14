from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.api.auth_deps import require_permission
from app.response.actions_store import ResponseActionsStore
from app.response.governance_store import WatchlistStore
from app.services import ServiceContext

router = APIRouter(prefix="/watchlist", tags=["watchlist"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


class WatchBody(BaseModel):
    target_type: str
    target_value: str
    reason: str
    actor: str = "system"
    case_id: str | None = None
    source: str = "manual"
    expires_hours: int | None = 24


class RemoveBody(BaseModel):
    actor: str = "system"
    reason: str = "manual_remove"


@router.get("")
def list_watchlist(target_type: str | None = None, active_only: bool = True, _user=Depends(require_permission("view_assets")), ctx: ServiceContext = Depends(get_ctx)):
    items = WatchlistStore(ctx.store).list(include_legacy=True)
    if target_type:
        items = [x for x in items if x.get("target_type") == target_type]
    if active_only:
        items = [x for x in items if x.get("status") == "active"]
    return {"items": items, "total": len(items)}


@router.get("/agents")
def list_agents(_user=Depends(require_permission("view_assets")), ctx: ServiceContext = Depends(get_ctx)):
    items = [x for x in WatchlistStore(ctx.store).list(include_legacy=True) if x.get("target_type") == "agent" and x.get("status") == "active"]
    return {"items": items, "agents": [x.get("target_value") for x in items], "total": len(items)}


@router.get("/ips")
def list_ips(_user=Depends(require_permission("view_assets")), ctx: ServiceContext = Depends(get_ctx)):
    items = [x for x in WatchlistStore(ctx.store).list(include_legacy=True) if x.get("target_type") == "ip" and x.get("status") == "active"]
    return {"items": items, "ips": [x.get("target_value") for x in items], "total": len(items)}


@router.post("")
def add_watchlist(body: WatchBody, _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    try:
        item = WatchlistStore(ctx.store).add(
            target_type=body.target_type,
            target_value=body.target_value,
            reason=body.reason,
            actor=body.actor,
            case_id=body.case_id,
            source=body.source,
            expires_hours=body.expires_hours,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    ResponseActionsStore(ctx.store).append(
        kind="watchlist_add",
        target=item["target_value"],
        target_type=item["target_type"],
        reason=item["reason"],
        result="success",
        details={"case_id": item.get("case_id"), "actor": item.get("actor"), "watchlist_id": item.get("id")},
    )
    return {"ok": True, "item": item}


@router.delete("/{item_id}")
def remove_watchlist(item_id: str, actor: str = Query("system"), reason: str = Query("manual_remove"), _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    item = WatchlistStore(ctx.store).remove(item_id, actor=actor, reason=reason)
    if not item:
        raise HTTPException(status_code=404, detail="watchlist item not found")
    ResponseActionsStore(ctx.store).append(
        kind="watchlist_remove",
        target=item.get("target_value"),
        target_type=item.get("target_type"),
        reason=reason,
        result="success",
        details={"actor": actor, "watchlist_id": item_id},
    )
    return {"ok": True, "item": item}


@router.delete("/target/{target_type}/{target_value}")
def remove_watchlist_target(target_type: str, target_value: str, actor: str = Query("system"), reason: str = Query("manual_remove"), _user=Depends(require_permission("manage_watchlist")), ctx: ServiceContext = Depends(get_ctx)):
    item = WatchlistStore(ctx.store).remove_target(target_type, target_value, actor=actor, reason=reason)
    ResponseActionsStore(ctx.store).append(
        kind="watchlist_remove",
        target=target_value,
        target_type=target_type,
        reason=reason,
        result="success",
        details={"actor": actor, "removed": bool(item)},
    )
    return {"ok": True, "item": item, "target_type": target_type, "target_value": target_value}
