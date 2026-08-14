from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from app.incident_engine.keys import incident_key
from app.incident_engine.policy import IncidentPolicy
from app.incident_engine.storage import IncidentRedisIndex, RotatingJsonlStore


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


class IncidentEngine:
    """
    Central incident engine.

    Input:
      - correlations (from correlator.get_active())
      - (optional) raw events (not required for v1)

    Output:
      - list of decisions (open/update/close/noop)
    """

    def __init__(
        self,
        *,
        redis_index: IncidentRedisIndex,
        jsonl_store: Optional[RotatingJsonlStore],
        policy: IncidentPolicy,
    ):
        self.redis = redis_index
        self.jsonl = jsonl_store
        self.policy = policy

    def _filter_and_compact_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for ev in events or []:
            if self.policy.is_noise_event(ev):
                continue
            out.append(self.policy.compact_event(ev))
        max_e = int(self.policy.max_evidence)
        if max_e > 0:
            out = out[-max_e:]
        return out

    def _calc_counters_from_events(self, events: List[Dict[str, Any]]) -> Dict[str, int]:
        event_count = len(events or [])
        sev_sum = 0
        for ev in events or []:
            try:
                sev_sum += int(ev.get("severity") or 0)
            except Exception:
                pass
        return {"event_count": event_count, "severity_sum": sev_sum}

    async def process_correlations(self, correlations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        decisions: List[Dict[str, Any]] = []

        now_epoch = int(time.time())
        now_iso = _now_iso()

        # 1) Upsert based on correlations
        for c in correlations:
            if self.policy.is_suppressed(c):
                decisions.append({"kind": "noop", "reason": "allowlist", "key": "n/a"})
                continue

            key = incident_key(c, detector="correlation", bucket_seconds=self.policy.bucket_seconds)

            raw_events = (c.get("events", []) or [])
            events = self._filter_and_compact_events(raw_events)

            # If after suppression nothing remains -> do nothing (this is how we stop DNS/MDNS noise)
            if not events:
                # still refresh last_seen so we don't thrash open/close behavior
                self.redis.set_last_seen(key, now_epoch)
                decisions.append({"kind": "noop", "reason": "suppressed_events", "key": key})
                continue

            # Recompute counters from filtered events (more accurate than correlation raw counters)
            counters = self._calc_counters_from_events(events)
                        # ---- production gate: do not open/update incidents for low-signal noise ----
            distinct_types = len({(e.get("event_type") or "").lower() for e in events if e.get("event_type")})

            if counters["event_count"] < int(getattr(self.policy, "min_event_count_to_open", 0)):
                self.redis.set_last_seen(key, now_epoch)
                decisions.append({"kind": "noop", "reason": "below_min_event_count", "key": key})
                continue

            if counters["severity_sum"] < int(getattr(self.policy, "min_severity_sum_to_open", 0)):
                self.redis.set_last_seen(key, now_epoch)
                decisions.append({"kind": "noop", "reason": "below_min_severity_sum", "key": key})
                continue

            if distinct_types < int(getattr(self.policy, "min_distinct_event_types", 1)):
                self.redis.set_last_seen(key, now_epoch)
                decisions.append({"kind": "noop", "reason": "low_diversity", "key": key})
                continue
            c2 = dict(c)
            c2["events"] = events
            c2["event_count"] = counters["event_count"]
            c2["severity_sum"] = counters["severity_sum"]

            # If we already have an open incident for this key -> update it
            open_id = self.redis.get_open_id(key)
            if open_id:
                inc = self.redis.get_incident(open_id)
                if not inc:
                    # mapping stale, clear it
                    self.redis.clear_open_id(key)
                else:
                    updated = self._apply_update(inc, c2, now_iso, now_epoch)
                    self.redis.set_incident(updated)
                    self.redis.ensure_indexed(updated["id"], score_epoch=updated.get("created_at_epoch", now_epoch))
                    self.redis.set_last_seen(key, now_epoch)
                    decisions.append({"kind": "update", "incident": updated, "key": key})
                    continue

            # No open incident -> cooldown check
            last_seen = self.redis.get_last_seen(key)
            if last_seen and (now_epoch - last_seen) < int(self.policy.cooldown_seconds):
                self.redis.set_last_seen(key, now_epoch)
                decisions.append({"kind": "noop", "reason": "cooldown", "key": key})
                continue

            # Open a new incident
            inc = self._new_incident_from_corr(key, c2, now_iso, now_epoch)
            self.redis.set_incident(inc)
            self.redis.set_open_id(key, inc["id"])
            self.redis.set_last_seen(key, now_epoch)
            self.redis.ensure_indexed(inc["id"], score_epoch=inc["created_at_epoch"])

            if self.jsonl:
                await self.jsonl.append({"type": "open", **inc})

            decisions.append({"kind": "open", "incident": inc, "key": key})

        # 2) Auto-close stale open incidents (best-effort, O(N) over currently open keys)
        try:
            for open_key in self.redis.r.scan_iter(match=self.redis._k("incident_open:*")):
                incident_id = self.redis.r.get(open_key)
                if not incident_id:
                    continue
                inc = self.redis.get_incident(incident_id)
                if not inc:
                    continue
                if inc.get("status") != "open":
                    continue

                updated_epoch = int(inc.get("updated_at_epoch") or inc.get("created_at_epoch") or 0)
                if updated_epoch and (now_epoch - updated_epoch) >= int(self.policy.auto_close_seconds):
                    inc["status"] = "closed"
                    inc["closed_at"] = now_iso
                    inc["closed_at_epoch"] = now_epoch
                    self.redis.set_incident(inc)

                    # clear open mapping
                    sha = open_key.split("incident_open:", 1)[-1]
                    self.redis.clear_open_id(sha)

                    if self.jsonl:
                        await self.jsonl.append({"type": "close", **inc})

                    decisions.append({"kind": "close", "incident": inc, "key": sha})
        except Exception:
            pass

        return decisions

    def _new_incident_from_corr(self, key: str, c: Dict[str, Any], now_iso: str, now_epoch: int) -> Dict[str, Any]:
        src = c.get("source_ip")
        sev_sum = int(c.get("severity_sum", 0) or 0)
        event_count = int(c.get("event_count", 0) or len(c.get("events", []) or []))
        severity = min(10, max(1, int((sev_sum / 5) or 3)))

        incident_id = str(uuid.uuid4())
        title = f"Correlation spike from {src}" if src else "Correlation spike"

        evidence = (c.get("events", []) or [])[: int(self.policy.max_evidence)]

        return {
            "id": incident_id,
            "key": key,
            "created_at": now_iso,
            "created_at_epoch": now_epoch,
            "updated_at": now_iso,
            "updated_at_epoch": now_epoch,
            "title": title,
            "severity": severity,
            "source_ip": src,
            "status": "open",
            "event_count": event_count,
            "severity_sum": sev_sum,
            "evidence": evidence,
        }

    def _apply_update(self, inc: Dict[str, Any], c: Dict[str, Any], now_iso: str, now_epoch: int) -> Dict[str, Any]:
        inc = dict(inc)

        sev_sum = int(c.get("severity_sum", 0) or 0)
        event_count = int(c.get("event_count", 0) or len(c.get("events", []) or []))

        inc["event_count"] = int(inc.get("event_count", 0) or 0) + event_count
        inc["severity_sum"] = int(inc.get("severity_sum", 0) or 0) + sev_sum
        inc["severity"] = min(10, max(1, int((int(inc["severity_sum"]) / 5) or inc.get("severity", 3))))

        evidence = list(inc.get("evidence", []) or [])
        new_ev = (c.get("events", []) or [])
        if new_ev:
            evidence.extend(new_ev)
            max_e = int(self.policy.max_evidence)
            if max_e > 0:
                evidence = evidence[-max_e:]
            inc["evidence"] = evidence

        inc["updated_at"] = now_iso
        inc["updated_at_epoch"] = now_epoch
        return inc