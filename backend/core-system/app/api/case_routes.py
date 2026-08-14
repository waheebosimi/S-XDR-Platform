from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.cases.state_store import CaseStateStore
from app.api.auth_deps import require_permission
from app.intelligence.store import IntelligenceStore
from app.realtime.event_bus import LiveEventBus
from app.response.models import Recommendation as QueueRecommendation
from app.response.queue_builder import ResponseQueueBuilder
from app.response.queue_models import ResponseQueueResponse
from app.services import ServiceContext

router = APIRouter(tags=["cases"])


class CaseStateBody(BaseModel):
    state: str
    reason: str = ""


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _queue_risk(value: str) -> str:
    risk = str(value or "medium").lower()
    if risk == "critical":
        return "high"
    if risk in {"low", "medium", "high"}:
        return risk
    return "medium"


def _to_queue_recommendation(item: dict) -> QueueRecommendation:
    target_type = item.get("target_type") or "none"
    target_value = item.get("target_value")
    action = item.get("action") or "investigate_endpoint"

    return QueueRecommendation(
        id=item.get("id") or f"intel-{action}-{target_type}-{target_value or 'none'}",
        action=action,
        target_type=target_type,
        target_value=target_value,
        source=item.get("source") or "sxdr",
        risk=_queue_risk(item.get("risk") or "medium"),
        reason=item.get("rationale_ar") or item.get("title_ar") or "intelligence recommendation",
        executable=action in {"add_watchlist", "block_ip", "unblock_ip"},
        event_type=None,
        rule=item.get("title_ar"),
        severity=None,
        agent=target_value if target_type == "agent" else None,
        src_ip=target_value if target_type == "ip" else None,
    )


def _merge_case_list(ctx: ServiceContext, items):
    state_store = CaseStateStore(ctx.store)
    return [state_store.merge_case(item) for item in items]


def _get_case_or_404(ctx: ServiceContext, case_id: str) -> Dict[str, Any]:
    intel = IntelligenceStore(ctx.store)
    state_store = CaseStateStore(ctx.store)
    item = intel.get_case(case_id)
    if not item:
        raise HTTPException(status_code=404, detail="case not found")
    merged = state_store.merge_case(item)
    if not merged:
        raise HTTPException(status_code=404, detail="case not found")
    return merged


@router.get("/patterns/latest")
def latest_patterns(limit: int = Query(50, ge=1, le=300), ctx: ServiceContext = Depends(get_ctx)):
    store = IntelligenceStore(ctx.store)
    items = store.list_patterns(limit=limit)
    return {"patterns": items, "total": len(items)}


@router.get("/cases/latest")
def latest_cases(limit: int = Query(50, ge=1, le=300), ctx: ServiceContext = Depends(get_ctx)):
    store = IntelligenceStore(ctx.store)
    items = store.list_cases(limit=limit)
    merged = _merge_case_list(ctx, items)
    return {"cases": merged, "total": len(merged)}


@router.get("/cases/{case_id}")
def get_case(case_id: str, ctx: ServiceContext = Depends(get_ctx)):
    item = _get_case_or_404(ctx, case_id)
    return {"case": item}


@router.get("/cases/{case_id}/activity")
def get_case_activity(case_id: str, limit: int = Query(50, ge=1, le=200), ctx: ServiceContext = Depends(get_ctx)):
    _get_case_or_404(ctx, case_id)
    activity = CaseStateStore(ctx.store).list_activity(case_id, limit=limit)
    return {"items": activity, "total": len(activity)}


@router.post("/cases/{case_id}/state")
def set_case_state(case_id: str, body: CaseStateBody, _user=Depends(require_permission("manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    _get_case_or_404(ctx, case_id)
    state_store = CaseStateStore(ctx.store)
    payload = state_store.set_state(case_id, body.state, body.reason)
    state_store.append_activity(case_id, kind="case_state_change", reason=body.reason or body.state, details={"state": body.state})
    LiveEventBus(ctx.store).publish("case_state_changed", {"case_id": case_id, "state": body.state})
    merged = _get_case_or_404(ctx, case_id)
    return {"ok": True, "state": payload, "case": merged}


@router.post("/cases/{case_id}/review")
def set_case_in_review(case_id: str, _user=Depends(require_permission("manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    return set_case_state(case_id, CaseStateBody(state="in_review", reason="review_started"), _user, ctx)


@router.post("/cases/{case_id}/resolve")
def resolve_case(case_id: str, _user=Depends(require_permission("manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    return set_case_state(case_id, CaseStateBody(state="resolved", reason="resolved_from_case_page"), _user, ctx)


@router.post("/cases/{case_id}/suppress")
def suppress_case(case_id: str, _user=Depends(require_permission("manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    return set_case_state(case_id, CaseStateBody(state="suppressed", reason="suppressed_from_case_page"), _user, ctx)


@router.post("/cases/{case_id}/reopen")
def reopen_case(case_id: str, _user=Depends(require_permission("manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    return set_case_state(case_id, CaseStateBody(state="open", reason="reopened_from_case_page"), _user, ctx)


@router.get("/recommendations/latest")
def latest_recommendations(limit: int = Query(50, ge=1, le=300), ctx: ServiceContext = Depends(get_ctx)):
    store = IntelligenceStore(ctx.store)
    items = store.list_recommendations(limit=limit)
    return {"recommendations": items, "total": len(items)}


@router.post("/cases/{case_id}/queue-primary", response_model=ResponseQueueResponse)
def queue_primary_case_recommendation(case_id: str, _user=Depends(require_permission("execute_response", "manage_cases")), ctx: ServiceContext = Depends(get_ctx)):
    _get_case_or_404(ctx, case_id)
    intel = IntelligenceStore(ctx.store)
    builder = ResponseQueueBuilder(ctx.store)
    state_store = CaseStateStore(ctx.store)

    recs = intel.list_recommendations(limit=300)
    case_recs = [item for item in recs if item.get("case_id") == case_id]
    if not case_recs:
        raise HTTPException(status_code=404, detail="no recommendation found for case")

    primary = case_recs[0]
    items = builder.build_from_recommendations([_to_queue_recommendation(primary)])

    state_store.append_activity(
        case_id,
        kind="queue_primary_recommendation",
        reason="queued_from_case_page",
        details={
            "recommendation_id": primary.get("id"),
            "action": primary.get("action"),
            "target_type": primary.get("target_type"),
            "target_value": primary.get("target_value"),
            "queued_items": len(items),
        },
    )
    LiveEventBus(ctx.store).publish("case_primary_queued", {"case_id": case_id, "recommendation_id": primary.get("id"), "queued_items": len(items)})
    return {"items": items, "total": len(items)}


@router.get("/decision/pending", response_model=ResponseQueueResponse)
def decision_pending(limit: int = Query(50, ge=1, le=300), ctx: ServiceContext = Depends(get_ctx)):
    builder = ResponseQueueBuilder(ctx.store)
    items = builder._load_list("pending")[:limit]
    return {"items": items, "total": len(items)}


@router.get("/decision/history", response_model=ResponseQueueResponse)
def decision_history(limit: int = Query(50, ge=1, le=300), ctx: ServiceContext = Depends(get_ctx)):
    builder = ResponseQueueBuilder(ctx.store)
    items = builder._load_list("history")[:limit]
    return {"items": items, "total": len(items)}
