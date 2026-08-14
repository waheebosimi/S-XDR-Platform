from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


VALID_CASE_STATES = {"open", "in_review", "resolved", "suppressed"}


class CaseStateStore:
    def __init__(self, store):
        self.store = store
        self.r = store.r

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _overlay_key(self, case_id: str) -> str:
        return self.store.key(f"case:overlay:{case_id}")

    def _activity_key(self, case_id: str) -> str:
        return self.store.key(f"case:activity:{case_id}")

    def get_overlay(self, case_id: str) -> Optional[Dict[str, Any]]:
        raw = self.r.get(self._overlay_key(case_id))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def set_state(self, case_id: str, state: str, reason: str = "") -> Dict[str, Any]:
        if state not in VALID_CASE_STATES:
            raise ValueError("invalid case state")
        payload = {
            "state": state,
            "reason": reason,
            "updated_at": self._now(),
        }
        self.r.set(self._overlay_key(case_id), json.dumps(payload, ensure_ascii=False))
        return payload

    def merge_case(self, case_item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not case_item:
            return None
        overlay = self.get_overlay(str(case_item.get("id")))
        if not overlay:
            return case_item
        merged = dict(case_item)
        merged["status"] = overlay.get("state") or case_item.get("status") or "open"
        merged["workflow_reason"] = overlay.get("reason") or ""
        merged["workflow_updated_at"] = overlay.get("updated_at") or case_item.get("updated_at")
        return merged

    def append_activity(
        self,
        case_id: str,
        kind: str,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        item = {
            "kind": kind,
            "reason": reason,
            "details": details or {},
            "created_at": self._now(),
        }
        items = self.list_activity(case_id, limit=500)
        items.insert(0, item)
        self.r.set(self._activity_key(case_id), json.dumps(items, ensure_ascii=False))
        return item

    def list_activity(self, case_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        raw = self.r.get(self._activity_key(case_id))
        if not raw:
            return []
        try:
            items = json.loads(raw)
            if isinstance(items, list):
                return items[:limit]
        except Exception:
            pass
        return []
