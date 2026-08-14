from __future__ import annotations

import json
import time
import uuid
from typing import List, Optional

from app.response.queue_models import ResponseQueueItem


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


class ResponseQueueStore:
    def __init__(self, redis_store):
        self.store = redis_store
        self.r = redis_store.r
        self.prefix = getattr(redis_store, "prefix", "sxdr")

    def _k(self, name: str) -> str:
        return f"{self.prefix}:{name}"

    def enqueue(
        self,
        *,
        action: str,
        target_type: str,
        target_value: Optional[str],
        risk: str,
        mode: str,
        reason: str,
        source: str = "sxdr",
        recommendation_id: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> ResponseQueueItem:
        item = ResponseQueueItem(
            id=str(uuid.uuid4()),
            action=action,
            target_type=target_type,  # type: ignore[arg-type]
            target_value=target_value,
            risk=risk,  # type: ignore[arg-type]
            mode=mode,  # type: ignore[arg-type]
            status="pending",
            reason=reason,
            source=source,  # type: ignore[arg-type]
            recommendation_id=recommendation_id,
            incident_id=incident_id,
            created_at=_now_iso(),
        )

        payload = item.model_dump()
        self.r.lpush(self._k("response:queue:pending"), json.dumps(payload, ensure_ascii=False))
        self.r.ltrim(self._k("response:queue:pending"), 0, 499)
        return item

    def list_pending(self, limit: int = 50) -> List[ResponseQueueItem]:
        raw_items = self.r.lrange(self._k("response:queue:pending"), 0, max(0, limit - 1))
        out: List[ResponseQueueItem] = []
        for raw in raw_items:
            try:
                out.append(ResponseQueueItem(**json.loads(raw)))
            except Exception:
                continue
        return out

    def get_pending(self, item_id: str) -> Optional[ResponseQueueItem]:
        raw_items = self.r.lrange(self._k("response:queue:pending"), 0, 499)
        for raw in raw_items:
            try:
                item = ResponseQueueItem(**json.loads(raw))
                if item.id == item_id:
                    return item
            except Exception:
                continue
        return None

    def mark_executed(self, item_id: str) -> Optional[ResponseQueueItem]:
        return self._update_status(item_id, "executed")

    def mark_rejected(self, item_id: str) -> Optional[ResponseQueueItem]:
        return self._update_status(item_id, "rejected")

    def _update_status(self, item_id: str, new_status: str) -> Optional[ResponseQueueItem]:
        key = self._k("response:queue:pending")
        raw_items = self.r.lrange(key, 0, 499)

        found: Optional[ResponseQueueItem] = None
        kept: List[str] = []

        for raw in raw_items:
            try:
                item = ResponseQueueItem(**json.loads(raw))
            except Exception:
                continue

            if item.id == item_id:
                item.status = new_status  # type: ignore[assignment]
                found = item
                self.r.lpush(
                    self._k("response:queue:history"),
                    json.dumps(item.model_dump(), ensure_ascii=False),
                )
                self.r.ltrim(self._k("response:queue:history"), 0, 499)
                continue

            kept.append(json.dumps(item.model_dump(), ensure_ascii=False))

        pipe = self.r.pipeline()
        pipe.delete(key)
        if kept:
            pipe.rpush(key, *reversed(kept))
        pipe.execute()

        return found

    def list_history(self, limit: int = 50) -> List[ResponseQueueItem]:
        raw_items = self.r.lrange(self._k("response:queue:history"), 0, max(0, limit - 1))
        out: List[ResponseQueueItem] = []
        for raw in raw_items:
            try:
                out.append(ResponseQueueItem(**json.loads(raw)))
            except Exception:
                continue
        return out
