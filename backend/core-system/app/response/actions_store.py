from __future__ import annotations

import json
import os
import time
import uuid
from typing import List

from app.response.models import ActionRecord


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


class ResponseActionsStore:
    def __init__(self, redis_store):
        self.store = redis_store
        self.r = redis_store.r
        self.prefix = getattr(redis_store, "prefix", "sxdr")
        self.jsonl_path = os.getenv("RESPONSE_ACTIONS_JSONL_PATH", "/app/data/response_actions.jsonl")

    def _k(self, name: str) -> str:
        return f"{self.prefix}:{name}"

    def append(
        self,
        *,
        kind: str,
        target: str | None,
        target_type: str | None,
        reason: str | None,
        result: str = "success",
        details: dict | None = None,
    ) -> ActionRecord:
        item = ActionRecord(
            id=str(uuid.uuid4()),
            kind=kind,
            target=target,
            target_type=target_type,
            reason=reason,
            result=result,
            details=details or {},
            created_at=_now_iso(),
        )
        payload = item.model_dump()

        self.r.lpush(self._k("response:actions"), json.dumps(payload, ensure_ascii=False))
        self.r.ltrim(self._k("response:actions"), 0, 999)

        try:
            os.makedirs(os.path.dirname(self.jsonl_path), exist_ok=True)
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(payload, ensure_ascii=False) + "\n")
        except Exception:
            pass

        return item

    def list(self, limit: int = 50) -> List[ActionRecord]:
        raw_items = self.r.lrange(self._k("response:actions"), 0, max(0, limit - 1))
        out: List[ActionRecord] = []
        for raw in raw_items:
            try:
                out.append(ActionRecord(**json.loads(raw)))
            except Exception:
                continue
        return out

    # ---- Watchlist IPs ----
    def add_watchlist_ip(self, ip: str) -> None:
        self.r.sadd(self._k("response:watchlist:ips"), ip)

    def remove_watchlist_ip(self, ip: str) -> None:
        self.r.srem(self._k("response:watchlist:ips"), ip)

    def is_watchlist_ip(self, ip: str) -> bool:
        try:
            return bool(self.r.sismember(self._k("response:watchlist:ips"), ip))
        except Exception:
            return False

    def list_watchlist_ips(self) -> List[str]:
        vals = self.r.smembers(self._k("response:watchlist:ips")) or set()
        return sorted(vals)

    # ---- Watchlist Agents ----
    def add_watchlist_agent(self, agent: str) -> None:
        self.r.sadd(self._k("response:watchlist:agents"), agent)

    def remove_watchlist_agent(self, agent: str) -> None:
        self.r.srem(self._k("response:watchlist:agents"), agent)

    def is_watchlist_agent(self, agent: str) -> bool:
        try:
            return bool(self.r.sismember(self._k("response:watchlist:agents"), agent))
        except Exception:
            return False

    def list_watchlist_agents(self) -> List[str]:
        vals = self.r.smembers(self._k("response:watchlist:agents")) or set()
        return sorted(vals)