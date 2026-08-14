from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.ai_orchestrator import AiOrchestrator
from app.services import ServiceContext

router = APIRouter(tags=["ai"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


@router.get("/ai/status")
def ai_status():
    import os

    return {
        "mode": os.getenv("AI_ORCH_MODE", "ollama"),
        "model": os.getenv("OLLAMA_MODEL", "llama3.1:8b-instruct"),
        "url": os.getenv("OLLAMA_URL", "http://127.0.0.1:11434"),
    }


@router.get("/ai/cases/{case_id}/analysis")
def ai_case_analysis(
    case_id: str,
    force_refresh: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    orch = AiOrchestrator(ctx.store)
    return {"analysis": orch.analyze_case(case_id=case_id, force_refresh=force_refresh)}


@router.get("/ai/cases/latest/overview")
def ai_cases_overview(
    limit: int = Query(5, ge=1, le=20),
    force_refresh: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    orch = AiOrchestrator(ctx.store)
    return orch.analyze_top_cases(limit=limit, force_refresh=force_refresh)
