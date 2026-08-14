from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def data_dir() -> Path:
    path = Path(os.getenv("SXDR_GOVERNANCE_DIR", "/app/data/governance"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _read_json(path: Path, fallback: Any) -> Any:
    if not path.exists():
        return fallback
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return fallback


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def stable_id(prefix: str, text: str = "") -> str:
    if text:
        return f"{prefix}-{hashlib.sha1(text.encode('utf-8', errors='ignore')).hexdigest()[:16]}"
    return f"{prefix}-{secrets.token_hex(8)}"


def action_safety(action: str) -> Dict[str, Any]:
    key = (action or "").strip().lower()
    if key in {"add_watchlist", "watch", "investigate_agent", "investigate_endpoint"}:
        return {"level": 1, "approval_required": False, "rollback_supported": True, "label_ar": "مراقبة آمنة"}
    if key in {"block_ip", "unblock_ip"}:
        return {"level": 2, "approval_required": True, "rollback_supported": True, "label_ar": "تحكم شبكي"}
    if key in {"isolate_endpoint", "unisolate_endpoint"}:
        return {"level": 3, "approval_required": True, "rollback_supported": True, "label_ar": "احتواء أصل"}
    if key in {"kill_process", "stop_service"}:
        return {"level": 4, "approval_required": True, "rollback_supported": False, "label_ar": "إجراء عالي الأثر"}
    return {"level": 2, "approval_required": True, "rollback_supported": False, "label_ar": "إجراء يحتاج مراجعة"}


class WatchlistStore:
    def __init__(self, redis_store: Any | None = None) -> None:
        self.redis_store = redis_store
        self.r = getattr(redis_store, "r", None)
        self.prefix = getattr(redis_store, "prefix", "sxdr") if redis_store else "sxdr"
        self.path = data_dir() / "watchlist.json"
        if not self.path.exists():
            _write_json(self.path, {"items": [], "updated_at": now_iso()})

    def _k(self, name: str) -> str:
        return f"{self.prefix}:{name}"

    def _items(self) -> List[Dict[str, Any]]:
        data = _read_json(self.path, {"items": []})
        items = data.get("items") if isinstance(data, dict) else []
        return items if isinstance(items, list) else []

    def _save(self, items: List[Dict[str, Any]]) -> None:
        _write_json(self.path, {"items": items, "updated_at": now_iso()})

    def _legacy_entries(self) -> List[Dict[str, Any]]:
        if self.r is None:
            return []
        out: List[Dict[str, Any]] = []
        try:
            agents = sorted(self.r.smembers(self._k("response:watchlist:agents")) or set())
            ips = sorted(self.r.smembers(self._k("response:watchlist:ips")) or set())
        except Exception:
            agents, ips = [], []
        for value in agents:
            out.append({
                "id": stable_id("legacy-watch", f"agent:{value}"),
                "target_type": "agent",
                "target_value": value,
                "reason": "موجود في قائمة المراقبة القديمة بدون سبب تفصيلي.",
                "source": "legacy_redis_set",
                "actor": "system",
                "status": "active",
                "created_at": None,
                "expires_at": None,
                "case_id": None,
                "legacy": True,
            })
        for value in ips:
            out.append({
                "id": stable_id("legacy-watch", f"ip:{value}"),
                "target_type": "ip",
                "target_value": value,
                "reason": "موجود في قائمة مراقبة عناوين IP القديمة بدون سبب تفصيلي.",
                "source": "legacy_redis_set",
                "actor": "system",
                "status": "active",
                "created_at": None,
                "expires_at": None,
                "case_id": None,
                "legacy": True,
            })
        return out

    def list(self, include_legacy: bool = True) -> List[Dict[str, Any]]:
        items = self._items()
        if include_legacy:
            existing = {(i.get("target_type"), i.get("target_value")) for i in items}
            for legacy in self._legacy_entries():
                key = (legacy.get("target_type"), legacy.get("target_value"))
                if key not in existing:
                    items.append(legacy)
        return items

    def add(
        self,
        *,
        target_type: str,
        target_value: str,
        reason: str,
        actor: str = "system",
        case_id: str | None = None,
        source: str = "manual",
        expires_hours: int | None = None,
    ) -> Dict[str, Any]:
        target_type = target_type.strip().lower()
        target_value = target_value.strip()
        if target_type not in {"agent", "ip", "user", "domain"}:
            raise ValueError("unsupported target_type")
        if not target_value:
            raise ValueError("target_value is required")
        items = [x for x in self._items() if not (x.get("target_type") == target_type and x.get("target_value") == target_value and x.get("status") == "active")]
        expires_at = None
        if expires_hours and expires_hours > 0:
            expires_at = (datetime.now(timezone.utc) + timedelta(hours=expires_hours)).isoformat()
        item = {
            "id": stable_id("watch", f"{target_type}:{target_value}:{now_iso()}"),
            "target_type": target_type,
            "target_value": target_value,
            "reason": reason or "manual_watchlist",
            "source": source,
            "case_id": case_id,
            "actor": actor or "system",
            "status": "active",
            "created_at": now_iso(),
            "expires_at": expires_at,
            "legacy": False,
        }
        items.insert(0, item)
        self._save(items[:1000])
        if self.r is not None:
            if target_type == "agent":
                self.r.sadd(self._k("response:watchlist:agents"), target_value)
            if target_type == "ip":
                self.r.sadd(self._k("response:watchlist:ips"), target_value)
        return item

    def remove(self, item_id: str, actor: str = "system", reason: str = "manual_remove") -> Optional[Dict[str, Any]]:
        items = self._items()
        removed: Optional[Dict[str, Any]] = None
        for item in items:
            if item.get("id") == item_id:
                item["status"] = "removed"
                item["removed_at"] = now_iso()
                item["removed_by"] = actor or "system"
                item["remove_reason"] = reason
                removed = item
                break
        if removed:
            self._save(items)
            if self.r is not None:
                if removed.get("target_type") == "agent":
                    self.r.srem(self._k("response:watchlist:agents"), removed.get("target_value"))
                if removed.get("target_type") == "ip":
                    self.r.srem(self._k("response:watchlist:ips"), removed.get("target_value"))
        return removed

    def remove_target(self, target_type: str, target_value: str, actor: str = "system", reason: str = "manual_remove") -> Optional[Dict[str, Any]]:
        for item in self.list(include_legacy=False):
            if item.get("target_type") == target_type and item.get("target_value") == target_value and item.get("status") == "active":
                return self.remove(str(item.get("id")), actor=actor, reason=reason)
        if self.r is not None:
            if target_type == "agent":
                self.r.srem(self._k("response:watchlist:agents"), target_value)
            if target_type == "ip":
                self.r.srem(self._k("response:watchlist:ips"), target_value)
        return None


class ResponseGovernanceStore:
    def __init__(self, redis_store: Any | None = None) -> None:
        self.redis_store = redis_store
        self.path = data_dir() / "response_decisions.json"
        if not self.path.exists():
            _write_json(self.path, {"items": [], "updated_at": now_iso()})

    def _items(self) -> List[Dict[str, Any]]:
        data = _read_json(self.path, {"items": []})
        items = data.get("items") if isinstance(data, dict) else []
        return items if isinstance(items, list) else []

    def _save(self, items: List[Dict[str, Any]]) -> None:
        _write_json(self.path, {"items": items, "updated_at": now_iso()})

    def list(self, status: str | None = None, limit: int = 100) -> List[Dict[str, Any]]:
        items = self._items()
        if status:
            items = [i for i in items if i.get("status") == status]
        return items[:limit]

    def get(self, decision_id: str) -> Optional[Dict[str, Any]]:
        for item in self._items():
            if item.get("id") == decision_id:
                return item
        return None

    def create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        action = str(payload.get("action") or payload.get("action_type") or "").strip()
        target_type = str(payload.get("target_type") or "agent").strip().lower()
        target_value = str(payload.get("target_value") or payload.get("target") or "").strip()
        if not action or not target_value:
            raise ValueError("action and target_value are required")
        safety = action_safety(action)
        item = {
            "id": stable_id("decision", f"{action}:{target_type}:{target_value}:{now_iso()}"),
            "action": action,
            "target_type": target_type,
            "target_value": target_value,
            "case_id": payload.get("case_id"),
            "risk": payload.get("risk") or payload.get("severity") or "medium",
            "reason": payload.get("reason") or "manual_decision",
            "evidence": payload.get("evidence") or [],
            "status": "pending" if safety["approval_required"] else "approved",
            "approval_required": bool(safety["approval_required"]),
            "safety_level": safety["level"],
            "safety_label_ar": safety["label_ar"],
            "rollback_supported": bool(safety["rollback_supported"]),
            "actor": payload.get("actor") or "system",
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "approved_by": None,
            "approved_at": None,
            "executed_by": None,
            "executed_at": None,
            "result": None,
            "execution_details": {},
            "source": payload.get("source") or "manual",
        }
        items = self._items()
        items.insert(0, item)
        self._save(items[:1000])
        return item

    def update_status(self, decision_id: str, *, status: str, actor: str, reason: str = "", details: Dict[str, Any] | None = None) -> Optional[Dict[str, Any]]:
        items = self._items()
        found: Optional[Dict[str, Any]] = None
        for idx, item in enumerate(items):
            if item.get("id") == decision_id:
                item["status"] = status
                item["updated_at"] = now_iso()
                if status == "approved":
                    item["approved_by"] = actor
                    item["approved_at"] = now_iso()
                elif status == "rejected":
                    item["rejected_by"] = actor
                    item["rejected_at"] = now_iso()
                    item["reject_reason"] = reason
                elif status in {"executed", "failed", "requested"}:
                    item["executed_by"] = actor
                    item["executed_at"] = now_iso()
                    item["result"] = status
                    item["execution_details"] = details or {}
                elif status == "rolled_back":
                    item["rolled_back_by"] = actor
                    item["rolled_back_at"] = now_iso()
                    item["rollback_reason"] = reason
                    item["execution_details"] = details or item.get("execution_details") or {}
                found = item
                items[idx] = item
                break
        if found:
            self._save(items)
        return found

    def seed_from_recommendations(self, recommendations: List[Dict[str, Any]], max_items: int = 20) -> List[Dict[str, Any]]:
        existing = self._items()
        existing_keys = {f"{i.get('action')}::{i.get('target_type')}::{i.get('target_value')}::{i.get('case_id') or i.get('incident_id')}" for i in existing}
        created: List[Dict[str, Any]] = []
        for rec in recommendations[:max_items]:
            action = str(rec.get("action") or "").strip()
            target_type = str(rec.get("target_type") or "agent").strip()
            target_value = str(rec.get("target_value") or rec.get("agent") or rec.get("src_ip") or "").strip()
            case_id = rec.get("case_id") or rec.get("incident_id")
            key = f"{action}::{target_type}::{target_value}::{case_id}"
            if not action or not target_value or key in existing_keys:
                continue
            try:
                item = self.create({
                    "action": action,
                    "target_type": target_type,
                    "target_value": target_value,
                    "case_id": case_id,
                    "risk": rec.get("risk") or "medium",
                    "reason": rec.get("rationale_ar") or rec.get("reason") or "recommendation",
                    "source": "recommendation_engine",
                    "actor": "system",
                    "evidence": rec.get("evidence") or [],
                })
                created.append(item)
                existing_keys.add(key)
            except Exception:
                continue
        return created
