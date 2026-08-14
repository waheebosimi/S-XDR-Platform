from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Generator


class LiveEventBus:
    def __init__(self, store):
        self.store = store
        self.r = store.r
        self.channel = self.store.key("live:events")

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def publish(self, kind: str, payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
        payload = payload or {}
        event = {
            "id": str(uuid.uuid4()),
            "type": kind,
            "kind": kind,
            "time": self._now(),
            "source": payload.get("source"),
            "asset": payload.get("asset"),
            "case_id": payload.get("case_id"),
            "risk_score": payload.get("risk_score"),
            "summary": payload.get("summary") or payload.get("title") or payload.get("title_ar"),
            "payload": payload,
            "created_at": self._now(),
        }
        self.r.publish(self.channel, json.dumps(event, ensure_ascii=False))
        return event

    def stream(self) -> Generator[str, None, None]:
        pubsub = self.r.pubsub(ignore_subscribe_messages=True)
        pubsub.subscribe(self.channel)
        try:
            yield "retry: 5000\n\n"
            yield f"id: hello-{int(time.time())}\nevent: hello\ndata: {json.dumps({'type': 'hello', 'kind': 'hello', 'time': self._now(), 'created_at': self._now()}, ensure_ascii=False)}\n\n"
            last_ping = time.time()
            while True:
                message = pubsub.get_message(timeout=1.0)
                if message and message.get("type") == "message":
                    raw = message.get("data")
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", errors="ignore")
                    try:
                        obj = json.loads(raw)
                        eid = str(obj.get("id") or uuid.uuid4())
                        ev = str(obj.get("type") or obj.get("kind") or "message")
                    except Exception:
                        eid = str(uuid.uuid4())
                        ev = "message"
                    yield f"id: {eid}\nevent: {ev}\ndata: {raw}\n\n"

                now = time.time()
                if now - last_ping >= 15:
                    payload = {"id": f"heartbeat-{int(now)}", "type": "heartbeat", "kind": "heartbeat", "time": self._now(), "created_at": self._now()}
                    yield f"id: {payload['id']}\nevent: heartbeat\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
                    last_ping = now
        finally:
            try:
                pubsub.close()
            except Exception:
                pass
