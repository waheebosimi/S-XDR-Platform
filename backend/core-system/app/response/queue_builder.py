from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.response.guards import is_in_protected_cidrs, is_protected_agent, is_public_ipv4


class ResponseQueueBuilder:
    """
    يبني عناصر الـqueue من التوصيات مع احترام الـpolicy القادمة من
    محرك القرار الذكي:
    - إذا recommendation.mode = manual تبقى manual
    - إذا recommendation.mode = auto تبقى auto
    - ثم تأتي الحواجز الأمنية بعد ذلك
    """

    def __init__(self, store):
        self.store = store
        self.r = store.r

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def _now_iso(self) -> str:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    def _get(self, obj: Any, name: str, default: Any = None) -> Any:
        if isinstance(obj, dict):
            return obj.get(name, default)
        return getattr(obj, name, default)

    def _candidate_keys(self, base: str) -> List[str]:
        # نحفظ على أكثر من مفتاح محتمل لتوافق أعلى مع الكود الموجود عندك
        names = [
            f"response:{base}",
            f"response_queue:{base}",
            base,
        ]
        out: List[str] = []
        for name in names:
            try:
                out.append(self.store.key(name))
            except Exception:
                out.append(name)
        return out

    def _load_list(self, base: str) -> List[Dict[str, Any]]:
        # 1) جرّب methods جاهزة إن كانت موجودة
        method_candidates = [
            f"get_{base}",
            f"get_response_{base}",
            f"list_{base}",
            f"list_response_{base}",
        ]
        for method_name in method_candidates:
            method = getattr(self.store, method_name, None)
            if callable(method):
                try:
                    data = method()
                    if isinstance(data, list):
                        return data
                except Exception:
                    pass

        # 2) fallback على redis
        for key in self._candidate_keys(base):
            try:
                raw = self.r.get(key)
                if raw:
                    data = json.loads(raw)
                    if isinstance(data, list):
                        return data
            except Exception:
                continue

        return []

    def _save_list(self, base: str, items: List[Dict[str, Any]]) -> None:
        # 1) جرّب methods جاهزة إن كانت موجودة
        method_candidates = [
            f"set_{base}",
            f"set_response_{base}",
            f"save_{base}",
            f"save_response_{base}",
        ]
        for method_name in method_candidates:
            method = getattr(self.store, method_name, None)
            if callable(method):
                try:
                    method(items)
                    return
                except Exception:
                    pass

        # 2) fallback على redis
        payload = json.dumps(items, ensure_ascii=False)
        for key in self._candidate_keys(base):
            try:
                self.r.set(key, payload)
            except Exception:
                continue

    def _dedupe_key(self, item: Dict[str, Any]) -> str:
        return "|".join(
            [
                str(item.get("recommendation_id") or ""),
                str(item.get("action") or ""),
                str(item.get("target_type") or ""),
                str(item.get("target_value") or ""),
            ]
        )

    # ------------------------------------------------------------------
    # policy / mode
    # ------------------------------------------------------------------
    def _choose_mode(
        self,
        action: str,
        target_type: str,
        target_value: Optional[str],
        risk: str,
        executable: bool,
        recommendation_mode: Optional[str],
    ) -> str:
        # الأولوية دائمًا لما خرج من محرك القرار
        if recommendation_mode in {"manual", "auto"}:
            mode = recommendation_mode
        else:
            mode = "auto" if executable and risk in {"high", "critical"} else "manual"

        # guards نهائية
        if target_type == "agent" and target_value and is_protected_agent(target_value):
            mode = "manual"

        if target_type == "ip" and target_value:
            if (not is_public_ipv4(target_value)) or is_in_protected_cidrs(target_value):
                mode = "manual"

        # investigate دائمًا manual
        if action == "investigate_endpoint":
            mode = "manual"

        return mode

    def _is_executable(self, action: str, target_type: str, target_value: Optional[str]) -> bool:
        if action == "add_watchlist":
            return target_type in {"agent", "ip"} and bool(target_value)

        if action in {"block_ip", "unblock_ip"}:
            return target_type == "ip" and bool(target_value)

        return False

    # ------------------------------------------------------------------
    # build
    # ------------------------------------------------------------------
    def build_one_queue_item(self, rec: Any) -> Dict[str, Any]:
        action = str(self._get(rec, "action", "investigate_endpoint"))
        target_type = str(self._get(rec, "target_type", "none"))
        target_value = self._get(rec, "target_value")
        risk = str(self._get(rec, "risk", "medium"))
        source = str(self._get(rec, "source", "sxdr"))
        reason = str(
            self._get(
                rec,
                "reason",
                self._get(rec, "rationale_ar", self._get(rec, "title_ar", "recommendation")),
            )
        )
        recommendation_id = self._get(rec, "id")
        incident_id = self._get(rec, "incident_id")
        recommendation_mode = self._get(rec, "mode")

        executable = self._is_executable(action, target_type, target_value)
        mode = self._choose_mode(
            action=action,
            target_type=target_type,
            target_value=target_value,
            risk=risk,
            executable=executable,
            recommendation_mode=recommendation_mode,
        )

        return {
            "id": str(uuid.uuid4()),
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "risk": risk,
            "mode": mode,
            "status": "pending",
            "reason": reason,
            "source": source,
            "recommendation_id": recommendation_id,
            "incident_id": incident_id,
            "created_at": self._now_iso(),
        }

    def build_from_recommendations(self, recommendations: List[Any]) -> List[Dict[str, Any]]:
        pending = self._load_list("pending")
        history = self._load_list("history")

        pending_keys = {self._dedupe_key(item) for item in pending}
        history_keys = {self._dedupe_key(item) for item in history}

        created: List[Dict[str, Any]] = []

        for rec in recommendations:
            item = self.build_one_queue_item(rec)
            key = self._dedupe_key(item)

            # لا نكرر نفس التوصية في pending أو history
            if key in pending_keys or key in history_keys:
                continue

            pending.append(item)
            pending_keys.add(key)
            created.append(item)

        self._save_list("pending", pending)
        return created