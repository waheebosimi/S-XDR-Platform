from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.schemas import CorrelationsResponse, IncidentsResponse, StatsResponse
from app.services import ServiceContext
from app.api.intelligence_routes import router as intelligence_router
from app.api.cases_workbench_routes import router as cases_workbench_router
from app.api.operations_routes import router as operations_router

router = APIRouter()


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _strip_evidence(items: list[dict], include_evidence: bool) -> list[dict]:
    """
    Production-friendly payload:
    - default: no evidence (keeps response small)
    - include_evidence=1 to return full payload
    """
    if include_evidence:
        return items
    out = []
    for it in items:
        x = dict(it)
        x["evidence"] = []
        out.append(x)
    return out


@router.get("/stats", response_model=StatsResponse)
def stats(ctx: ServiceContext = Depends(get_ctx)):
    st = ctx.store.get_stats()
    return {"stats": st, "cached_keys": ctx.store.count_keys("*")}


@router.get("/events/wazuh/latest")
def wazuh_latest(limit: int = 10, ctx: ServiceContext = Depends(get_ctx)):
    events = ctx.store.get_latest("wazuh")
    return {"events": events[: max(0, limit)], "total": len(events)}


@router.get("/events/suricata/latest")
def suricata_latest(limit: int = 10, ctx: ServiceContext = Depends(get_ctx)):
    events = ctx.store.get_latest("suricata")
    return {"events": events[: max(0, limit)], "total": len(events)}


@router.get("/correlations/active", response_model=CorrelationsResponse)
def correlations(
    limit: int = 50,
    include_events: bool = False,
    ctx: ServiceContext = Depends(get_ctx),
):
    items = ctx.store.get_active_correlations()
    try:
        items = sorted(items, key=lambda x: int(x.get("event_count", 0)), reverse=True)
    except Exception:
        pass
    items = items[: max(0, limit)]
    if not include_events:
        out = []
        for it in items:
            x = dict(it)
            x.pop("events", None)
            x["events"] = None
            out.append(x)
        items = out
    return {"correlations": items, "total": len(items)}


@router.get("/incidents", response_model=IncidentsResponse)
def list_incidents(
    limit: int = 50,
    include_evidence: bool = False,
    ctx: ServiceContext = Depends(get_ctx),
):
    incidents = ctx.store.list_incidents(limit=limit)
    incidents = _strip_evidence(incidents, include_evidence=include_evidence)
    return {"incidents": incidents, "total": len(incidents)}


@router.get("/incidents/open", response_model=IncidentsResponse)
def list_open_incidents(
    limit: int = 50,
    include_evidence: bool = False,
    ctx: ServiceContext = Depends(get_ctx),
):
    incidents = ctx.store.list_open_incidents(limit=limit)
    incidents = _strip_evidence(incidents, include_evidence=include_evidence)
    return {"incidents": incidents, "total": len(incidents)}


@router.get("/incidents/recent", response_model=IncidentsResponse)
def list_recent_incidents(
    days: int = 2,
    limit: int = 200,
    include_evidence: bool = False,
    ctx: ServiceContext = Depends(get_ctx),
):
    incidents = ctx.store.list_recent_incidents(days=days, limit=limit)
    incidents = _strip_evidence(incidents, include_evidence=include_evidence)
    return {"incidents": incidents, "total": len(incidents)}


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    include_evidence: bool = True,
    ctx: ServiceContext = Depends(get_ctx),
):
    item = ctx.store.get_incident(incident_id)
    if not item:
        raise HTTPException(status_code=404, detail="incident not found")
    if not include_evidence:
        item = dict(item)
        item["evidence"] = []
    return {"incident": item}


router.include_router(cases_workbench_router)
router.include_router(intelligence_router)
router.include_router(operations_router)
