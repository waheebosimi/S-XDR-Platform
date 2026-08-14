from __future__ import annotations
import json
from datetime import datetime, timezone
from typing import Any, Dict
from fastapi import APIRouter, Depends, Request
from app.services import ServiceContext

router = APIRouter(tags=["audit-intents"])

def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

@router.post("/audit/actions/intent")
async def record_action_intent(request: Request, ctx: ServiceContext = Depends(get_ctx)):
    payload = await request.json()
    actor = request.headers.get("X-SXDR-Actor", "ui")
    entry: Dict[str, Any] = {"actor": actor, "created_at": utc_now(), "payload": payload}
    key = ctx.store.key("audit:action-intents")
    ctx.store.r.lpush(key, json.dumps(entry, ensure_ascii=False))
    ctx.store.r.ltrim(key, 0, 199)
    return {"ok": True, "entry": entry}

@router.get("/audit/actions/intent")
def list_action_intents(ctx: ServiceContext = Depends(get_ctx)):
    key = ctx.store.key("audit:action-intents")
    raw_items = ctx.store.r.lrange(key, 0, 99)
    items = []
    for raw in raw_items:
        try:
            items.append(json.loads(raw))
        except Exception:
            continue
    return {"items": items, "total": len(items)}
