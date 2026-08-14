from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, HTTPException, Query

from app.operations import canonical_engine as ce

router = APIRouter(tags=["cases-workbench"])


@router.get("/cases-workbench")
def get_cases_workbench_safe(limit: int = Query(100, ge=1, le=500)) -> Dict[str, Any]:
    data = ce.build_cases(limit=limit)
    if isinstance(data, dict):
        return data
    return {"items": [], "total": 0}


@router.get("/cases/workbench")
def get_cases_workbench_compat(limit: int = Query(100, ge=1, le=500)) -> Dict[str, Any]:
    return get_cases_workbench_safe(limit=limit)


@router.get("/cases/{case_id}/workbench")
def get_case_workbench(case_id: str) -> Dict[str, Any]:
    data = ce.case_detail(case_id)
    if isinstance(data, dict) and data and not data.get("error"):
        return data
    for item in (ce.build_cases().get("items") or []):
        if str(item.get("id")) == str(case_id):
            return {"type": "operations_case", "case": item, **item}
    raise HTTPException(status_code=404, detail="case not found")
