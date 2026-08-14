from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.api.auth_deps import require_permission

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


def _dir() -> Path:
    path = Path(os.getenv("SXDR_PLAYBOOKS_DIR", "/app/data/playbooks"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _slug(value: str) -> str:
    clean = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in value.strip().lower())
    clean = "-".join(part for part in clean.split("-") if part)
    return clean[:80] or "playbook"


def _path(playbook_id: str) -> Path:
    return _dir() / f"{_slug(playbook_id)}.yaml"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read(path: Path) -> Dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        return {"id": path.stem, "enabled": False, "error": str(exc)}


def _validate(data: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not data.get("id"):
        errors.append("missing id")
    if not data.get("name_ar") and not data.get("name"):
        errors.append("missing name")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append("steps must be a non-empty list")
    return errors


def _seed() -> None:
    if list(_dir().glob("*.yaml")):
        return
    example = {
        "id": "hybrid-investigation-basic",
        "name_ar": "تحقيق أولي في قضية هجينة",
        "enabled": True,
        "mode": "manual",
        "description_ar": "خطوات آمنة عندما ترتبط مؤشرات Wazuh مع Suricata في قضية واحدة.",
        "trigger": {"case_type": "hybrid"},
        "steps": [
            {"id": "review_evidence", "title_ar": "مراجعة الأدلة", "type": "manual"},
            {"id": "watch_asset", "title_ar": "وضع الأصل تحت المراقبة", "type": "response", "action": "add_watchlist"},
            {"id": "collect_snapshot", "title_ar": "جمع لقطة تشغيل", "type": "runtime_snapshot"},
            {"id": "decide_isolation", "title_ar": "قرار العزل عند ارتفاع الخطر", "type": "approval", "action": "isolate_endpoint"},
        ],
    }
    _path(str(example["id"])).write_text(yaml.safe_dump(example, allow_unicode=True, sort_keys=False), encoding="utf-8")


class PlaybookBody(BaseModel):
    id: Optional[str] = None
    content: str


@router.get("")
def list_playbooks():
    _seed()
    items = []
    for path in sorted(_dir().glob("*.yaml")):
        data = _read(path)
        errors = _validate(data)
        items.append({
            "id": data.get("id") or path.stem,
            "name_ar": data.get("name_ar") or data.get("name") or path.stem,
            "enabled": bool(data.get("enabled", True)) and not errors,
            "mode": data.get("mode") or "manual",
            "steps": len(data.get("steps") or []),
            "description_ar": data.get("description_ar") or "",
            "errors": errors,
            "updated_at": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
        })
    return {"playbooks": items, "total": len(items)}


@router.get("/{playbook_id}")
def get_playbook(playbook_id: str):
    path = _path(playbook_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="playbook not found")
    data = _read(path)
    return {"playbook": data, "content": path.read_text(encoding="utf-8"), "errors": _validate(data)}


@router.post("")
def save_playbook(body: PlaybookBody, _user=Depends(require_permission("manage_playbooks", "manage_rules"))):
    try:
        data = yaml.safe_load(body.content) or {}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid yaml: {exc}")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="playbook must be a YAML object")
    playbook_id = body.id or data.get("id") or hashlib.sha1(body.content.encode("utf-8")).hexdigest()[:12]
    data["id"] = str(playbook_id)
    data["updated_at"] = _now_iso()
    errors = _validate(data)
    _path(str(playbook_id)).write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return {"ok": True, "id": str(playbook_id), "errors": errors, "playbook": data}


@router.delete("/{playbook_id}")
def delete_playbook(playbook_id: str, _user=Depends(require_permission("manage_playbooks", "manage_rules"))):
    path = _path(playbook_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="playbook not found")
    path.unlink()
    return {"ok": True, "id": playbook_id}


@router.post("/{playbook_id}/dry-run")
def dry_run_playbook(playbook_id: str, _user=Depends(require_permission("manage_playbooks", "manage_rules"))):
    path = _path(playbook_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="playbook not found")
    data = _read(path)
    errors = _validate(data)
    steps = data.get("steps") or []
    return {"ok": not errors, "id": playbook_id, "errors": errors, "plan": steps, "mode": data.get("mode") or "manual"}
