from __future__ import annotations

import json
from typing import Any, Dict, Optional


class AiAnalysisCache:
    def __init__(self, store):
        self.store = store
        self.r = store.r

    def _key(self, case_id: str, updated_at: str) -> str:
        return self.store.key(f"ai:case:{case_id}:{updated_at}")

    def get(self, case_id: str, updated_at: str) -> Optional[Dict[str, Any]]:
        raw = self.r.get(self._key(case_id, updated_at))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def set(self, case_id: str, updated_at: str, payload: Dict[str, Any], ttl_seconds: int = 900) -> None:
        key = self._key(case_id, updated_at)
        self.r.set(key, json.dumps(payload, ensure_ascii=False))
        self.r.expire(key, ttl_seconds)
