from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse

from app.realtime.event_bus import LiveEventBus
from app.services import ServiceContext
from app.api.auth_deps import require_user

router = APIRouter(tags=["realtime"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


@router.get("/stream/events")
def stream_events(_user=Depends(require_user), ctx: ServiceContext = Depends(get_ctx)):
    bus = LiveEventBus(ctx.store)
    headers = {
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
        "Access-Control-Allow-Origin": "*",
    }
    return StreamingResponse(bus.stream(), media_type="text/event-stream", headers=headers)
