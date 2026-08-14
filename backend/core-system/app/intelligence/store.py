from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from app.response.actions_store import ResponseActionsStore
from app.state.redis_store import RedisStore


class IntelligenceStore:
    def __init__(self, store: RedisStore):
        self.store = store
        self.r = store.r

    def _k(self, name: str) -> str:
        return self.store.key(f"intel:{name}")

    def save_patterns(self, items: List[Dict[str, Any]], ttl_seconds: int = 300) -> None:
        self.r.set(self._k("patterns:latest"), json.dumps(items, ensure_ascii=False))
        self.r.expire(self._k("patterns:latest"), ttl_seconds)

    def list_patterns(self, limit: int = 50) -> List[Dict[str, Any]]:
        raw = self.r.get(self._k("patterns:latest"))
        if not raw:
            return []
        try:
            items = json.loads(raw)
            return items[:limit]
        except Exception:
            return []

    def save_cases(self, items: List[Dict[str, Any]], ttl_seconds: int = 1800) -> None:
        self.r.set(self._k("cases:latest"), json.dumps(items, ensure_ascii=False))
        self.r.expire(self._k("cases:latest"), ttl_seconds)
        for item in items:
            cid = item.get("id")
            if cid:
                self.r.set(self._k(f"case:{cid}"), json.dumps(item, ensure_ascii=False))
                self.r.expire(self._k(f"case:{cid}"), ttl_seconds)

    def list_cases(self, limit: int = 50) -> List[Dict[str, Any]]:
        raw = self.r.get(self._k("cases:latest"))
        if not raw:
            return []
        try:
            items = json.loads(raw)
            return items[:limit]
        except Exception:
            return []

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        raw = self.r.get(self._k(f"case:{case_id}"))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def save_recommendations(self, items: List[Dict[str, Any]], ttl_seconds: int = 600) -> None:
        self.r.set(self._k("recommendations:latest"), json.dumps(items, ensure_ascii=False))
        self.r.expire(self._k("recommendations:latest"), ttl_seconds)

    def list_recommendations(self, limit: int = 50) -> List[Dict[str, Any]]:
        raw = self.r.get(self._k("recommendations:latest"))
        if not raw:
            return []
        try:
            items = json.loads(raw)
            return items[:limit]
        except Exception:
            return []

    def watchlist_agents(self) -> List[str]:
        return ResponseActionsStore(self.store).list_watchlist_agents()

    def watchlist_ips(self) -> List[str]:
        return ResponseActionsStore(self.store).list_watchlist_ips()