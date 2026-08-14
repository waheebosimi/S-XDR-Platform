"""Redis storage layer.

What we store in Redis:
- Cursors (wazuh/suricata last position)
- Small caches (latest events, active correlations, stats)
- Incidents metadata (open incidents)

We intentionally do NOT store every raw log in Redis to keep memory predictable.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import redis


class RedisStore:
    def __init__(self, host: str, port: int, db: int = 0, prefix: str = "sxdr"):
        self.r = redis.Redis(host=host, port=port, db=db, decode_responses=True)
        self.prefix = prefix

    def key(self, name: str) -> str:
        return f"{self.prefix}:{name}"

    # ---- Health ----
    def ping(self) -> bool:
        try:
            return bool(self.r.ping())
        except Exception:
            return False

    # ---- Cursors ----
    # Suricata (file byte offset)
    def get_suricata_pos(self) -> int:
        v = self.r.get(self.key("last_suricata_pos"))
        try:
            return int(v) if v else 0
        except Exception:
            return 0

    def set_suricata_pos(self, pos: int) -> None:
        self.r.set(self.key("last_suricata_pos"), str(pos))

    # Wazuh / OpenSearch (cursor = hit.sort list via search_after)
    def get_wazuh_cursor_sort(self) -> Optional[List[Any]]:
        v = self.r.get(self.key("last_wazuh_cursor_sort"))
        if not v:
            return None
        try:
            cur = json.loads(v)
            return cur if isinstance(cur, list) else None
        except Exception:
            return None

    def set_wazuh_cursor_sort(self, sort_vals: List[Any]) -> None:
        self.r.set(self.key("last_wazuh_cursor_sort"), json.dumps(sort_vals))

    # Backward-compatible legacy cursor (ts_ms|_id), optional.
    def get_wazuh_cursor(self) -> Optional[Tuple[int, str]]:
        v = self.r.get(self.key("last_wazuh_cursor"))
        if not v:
            return None
        try:
            ts_s, _id = v.split("|", 1)
            return int(ts_s), _id
        except Exception:
            return None

    def set_wazuh_cursor(self, ts_ms: int, doc_id: str) -> None:
        self.r.set(self.key("last_wazuh_cursor"), f"{ts_ms}|{doc_id}")

    # ---- Stats ----
    def incr(self, counter: str, by: int = 1) -> int:
        return int(self.r.incrby(self.key(f"stats:{counter}"), by))

    def set_start_time(self, iso: str) -> None:
        self.r.set(self.key("stats:start_time"), iso)

    def get_stats(self) -> Dict[str, Any]:
        def gi(name: str) -> int:
            v = self.r.get(self.key(f"stats:{name}"))
            return int(v) if v else 0

        start_time = self.r.get(self.key("stats:start_time")) or ""
        return {
            "wazuh_events_processed": gi("wazuh_events_processed"),
            "suricata_events_processed": gi("suricata_events_processed"),
            "correlated_events": gi("correlated_events"),
            "incidents_created": gi("incidents_created"),
            "start_time": start_time,
        }

    # ---- Latest events cache (rolling window for UI) ----
    def _latest_list_key(self, stream: str) -> str:
        return self.key(f"latest:list:{stream}")

    def _latest_legacy_key(self, stream: str) -> str:
        return self.key(f"latest:{stream}")

    def _sort_latest_events(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        try:
            return sorted(
                items,
                key=lambda x: str(
                    x.get("timestamp")
                    or x.get("@timestamp")
                    or x.get("created_at")
                    or ""
                ),
                reverse=True,
            )
        except Exception:
            return items

    def cache_latest(
        self,
        stream: str,
        events: List[Dict[str, Any]],
        ttl_seconds: int = 86400,
        max_items: int = 1000,
    ) -> None:
        """
        Rolling cache for UI:
        - append new events
        - keep only latest max_items
        - long enough TTL so pages do not empty after a few minutes
        """
        if not events:
            return

        list_key = self._latest_list_key(stream)

        pipe = self.r.pipeline()
        for event in events:
            try:
                pipe.lpush(list_key, json.dumps(event, ensure_ascii=False))
            except Exception:
                continue

        pipe.ltrim(list_key, 0, max(0, max_items - 1))
        pipe.expire(list_key, ttl_seconds)

        # Keep a backward-compatible snapshot too (small convenience only)
        try:
            latest_snapshot = self._sort_latest_events(events)[: min(len(events), 200)]
            pipe.set(self._latest_legacy_key(stream), json.dumps(latest_snapshot, ensure_ascii=False))
            pipe.expire(self._latest_legacy_key(stream), ttl_seconds)
        except Exception:
            pass

        pipe.execute()

    def get_latest(self, stream: str) -> List[Dict[str, Any]]:
        list_key = self._latest_list_key(stream)
        raw_items = self.r.lrange(list_key, 0, -1)

        if raw_items:
            out: List[Dict[str, Any]] = []
            for raw in raw_items:
                try:
                    item = json.loads(raw)
                    if isinstance(item, dict):
                        out.append(item)
                except Exception:
                    continue
            return self._sort_latest_events(out)

        # fallback للنسخة القديمة إذا لم يوجد rolling list بعد
        legacy = self.r.get(self._latest_legacy_key(stream))
        if not legacy:
            return []

        try:
            items = json.loads(legacy)
            if isinstance(items, list):
                return self._sort_latest_events(items)
        except Exception:
            pass

        return []

    # ---- Correlations ----
    def set_active_correlations(self, items: List[Dict[str, Any]], ttl_seconds: int = 600) -> None:
        k = self.key("correlations:active")
        self.r.set(k, json.dumps(items))
        self.r.expire(k, ttl_seconds)

    def get_active_correlations(self) -> List[Dict[str, Any]]:
        v = self.r.get(self.key("correlations:active"))
        if not v:
            return []
        try:
            return json.loads(v)
        except Exception:
            return []

    # ---- Incidents (legacy) ----
    # NOTE: engine v1 primarily maintains incidents via incident_engine.storage.IncidentRedisIndex.
    # We keep these for backward compatibility and for older code paths.
    def add_incident(self, incident: Dict[str, Any]) -> None:
        iid = incident["id"]
        self.r.set(self.key(f"incident:{iid}"), json.dumps(incident))
        score = incident.get("created_at_epoch", int(time.time()))
        self.r.zadd(self.key("incidents:index"), {iid: score})
        self.incr("incidents_created", 1)

    # ---- Incidents (production access) ----
    def _incidents_dir(self) -> str:
        return os.getenv("INCIDENTS_DIR", "/app/data")

    def _read_jsonl_tail(self, path: str, limit: int) -> List[Dict[str, Any]]:
        if not os.path.exists(path):
            return []
        out: List[Dict[str, Any]] = []
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        continue
        except Exception:
            return []
        return out[-max(0, limit):]

    def list_recent_incidents(self, days: int = 2, limit: int = 200) -> List[Dict[str, Any]]:
        base = self._incidents_dir()
        out: List[Dict[str, Any]] = []

        days = max(1, int(days))
        limit = max(1, int(limit))

        for i in range(days):
            d = (datetime.utcnow().date() - timedelta(days=i)).isoformat()
            path = os.path.join(base, f"incidents-{d}.jsonl")
            out.extend(self._read_jsonl_tail(path, limit=limit))
            if len(out) >= limit:
                break

        return out[-limit:]

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        raw = self.r.get(self.key(f"incident:{incident_id}"))
        if raw:
            try:
                return json.loads(raw)
            except Exception:
                pass

        items = self.list_recent_incidents(days=2, limit=5000)
        found = None
        for it in items:
            if it.get("id") == incident_id:
                found = it
        return found

    def list_open_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, int(limit))
        out: List[Dict[str, Any]] = []

        pattern = self.key("incident_open:*")
        try:
            for open_key in self.r.scan_iter(match=pattern):
                iid = self.r.get(open_key)
                if not iid:
                    continue
                raw = self.r.get(self.key(f"incident:{iid}"))
                if not raw:
                    continue
                try:
                    inc = json.loads(raw)
                except Exception:
                    continue
                if inc.get("status") == "open":
                    out.append(inc)
        except Exception:
            pass

        out.sort(
            key=lambda x: int(x.get("updated_at_epoch") or x.get("created_at_epoch") or 0),
            reverse=True,
        )
        return out[:limit]

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, int(limit))

        recent = self.list_recent_incidents(days=2, limit=max(200, limit * 5))
        latest_by_id: Dict[str, Dict[str, Any]] = {}
        for it in recent:
            iid = it.get("id")
            if not iid:
                continue
            latest_by_id[iid] = it

        for inc in self.list_open_incidents(limit=max(200, limit * 3)):
            iid = inc.get("id")
            if iid:
                latest_by_id[iid] = inc

        merged = list(latest_by_id.values())
        merged.sort(
            key=lambda x: int(x.get("updated_at_epoch") or x.get("created_at_epoch") or 0),
            reverse=True,
        )
        return merged[:limit]

    def count_keys(self, pattern: str) -> int:
        return len(list(self.r.scan_iter(match=self.key(pattern))))