from __future__ import annotations

import json
import time
from typing import Any, Dict, Optional

from app.state.redis_store import RedisStore


class IncidentRedisIndex:
    """
    Redis helpers for incident engine:
    - open incident lookup by incident_key
    - cooldown tracking
    - incident get/update
    """

    def __init__(self, store: RedisStore):
        self.store = store
        self.r = store.r

    def _k(self, name: str) -> str:
        return self.store.key(name)

    # ---- Incident records ----
    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        raw = self.r.get(self._k(f"incident:{incident_id}"))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def set_incident(self, incident: Dict[str, Any]) -> None:
        iid = incident["id"]
        self.r.set(self._k(f"incident:{iid}"), json.dumps(incident))

    # ---- Open mapping ----
    def get_open_id(self, incident_key: str) -> Optional[str]:
        return self.r.get(self._k(f"incident_open:{incident_key}"))

    def set_open_id(self, incident_key: str, incident_id: str) -> None:
        self.r.set(self._k(f"incident_open:{incident_key}"), incident_id)

    def clear_open_id(self, incident_key: str) -> None:
        self.r.delete(self._k(f"incident_open:{incident_key}"))

    # ---- Cooldown ----
    def get_last_seen(self, incident_key: str) -> Optional[int]:
        v = self.r.get(self._k(f"incident_last_seen:{incident_key}"))
        try:
            return int(v) if v else None
        except Exception:
            return None

    def set_last_seen(self, incident_key: str, epoch: int) -> None:
        self.r.set(self._k(f"incident_last_seen:{incident_key}"), str(epoch))

    # ---- Index for listing (reuse existing) ----
    def ensure_indexed(self, incident_id: str, score_epoch: Optional[int] = None) -> None:
        if score_epoch is None:
            score_epoch = int(time.time())
        self.r.zadd(self._k("incidents:index"), {incident_id: score_epoch})
