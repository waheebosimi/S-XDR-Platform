from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

from fastapi import APIRouter, Depends, Query

from app.api.auth_deps import require_user

router = APIRouter(prefix="/audit", tags=["audit"])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _data_roots() -> List[Path]:
    out = []
    for raw in [os.getenv("SXDR_GOVERNANCE_DIR"), "/app/data/governance", "/app/data", "data", "core-system/data"]:
        if raw:
            p = Path(raw)
            if p.exists():
                out.append(p)
    return out


def _read_jsonl(path: Path, source: str) -> Iterable[Dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()[-1000:]
    except Exception:
        return []
    rows = []
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            obj.setdefault("source", source)
            rows.append(obj)
    return rows


def _norm(row: Dict[str, Any], source: str) -> Dict[str, Any]:
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    proof = row.get("proof") if isinstance(row.get("proof"), dict) else {}
    return {
        "time": row.get("time") or row.get("created_at") or row.get("updated_at") or row.get("executed_at") or proof.get("executed_at") or _now(),
        "actor": row.get("actor") or row.get("created_by") or row.get("updated_by") or row.get("executed_by") or proof.get("actor") or details.get("actor") or "غير متوفر حاليًا",
        "action": row.get("action") or row.get("kind") or row.get("event") or source,
        "target": row.get("target") or row.get("target_value") or row.get("asset") or row.get("ip") or proof.get("asset") or proof.get("ip") or "",
        "target_type": row.get("target_type") or row.get("type") or "",
        "result": row.get("result") or row.get("status") or "success",
        "case_id": row.get("case_id") or details.get("case_id") or proof.get("case_id") or "",
        "source": row.get("source") or source,
        "severity": row.get("severity") or details.get("severity") or "low",
        "details": details or row,
    }


def _response_state_events(root: Path) -> List[Dict[str, Any]]:
    path = root / "operations_response_state.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except Exception:
        data = {}
    decisions = data.get("decisions") if isinstance(data, dict) and isinstance(data.get("decisions"), dict) else {}
    rows: List[Dict[str, Any]] = []
    for decision in decisions.values():
        if not isinstance(decision, dict):
            continue
        action = str(decision.get("last_action") or decision.get("action") or "execute")
        status = str(decision.get("status") or "")
        event_action = "response.approve" if status == "approved" or action == "approve" else "response.execute"
        result = decision.get("result") if isinstance(decision.get("result"), dict) else {}
        proof = result.get("proof") if isinstance(result.get("proof"), dict) else {}
        rows.append({
            "time": decision.get("updated_at") or proof.get("executed_at") or decision.get("executed_at") or _now(),
            "actor": decision.get("actor") or decision.get("executed_by") or proof.get("actor") or "غير متوفر حاليًا",
            "action": event_action,
            "target": decision.get("asset") or proof.get("asset") or "",
            "target_type": "asset",
            "result": "success" if status in {"executed", "approved"} else status or "success",
            "case_id": decision.get("case_id") or proof.get("case_id") or "",
            "source": "response",
            "severity": "medium",
            "details": decision,
        })
        for audit in decision.get("audit") or []:
            if not isinstance(audit, dict):
                continue
            audit_status = str(audit.get("status") or status or "")
            rows.append({
                "time": audit.get("at") or decision.get("updated_at") or _now(),
                "actor": audit.get("actor") or decision.get("actor") or proof.get("actor") or "غير متوفر حاليًا",
                "action": "response.approve" if audit_status == "approved" else "response.execute",
                "target": decision.get("asset") or proof.get("asset") or "",
                "target_type": "asset",
                "result": "success" if audit_status in {"executed", "approved"} else audit_status or "success",
                "case_id": decision.get("case_id") or proof.get("case_id") or "",
                "source": "response",
                "severity": "medium",
                "details": {"decision": decision, "audit": audit},
            })
    return rows


def _response_proof_events(root: Path) -> List[Dict[str, Any]]:
    path = root / "response_execution_proofs.jsonl"
    if not path.exists():
        return []
    rows: List[Dict[str, Any]] = []
    for row in _read_jsonl(path, "response"):
        proof = row.get("proof") if isinstance(row.get("proof"), dict) else {}
        action = proof.get("action") or row.get("action") or "execute"
        rows.append({
            "time": proof.get("executed_at") or row.get("executed_at") or row.get("time") or _now(),
            "actor": proof.get("actor") or row.get("actor") or "غير متوفر حاليًا",
            "action": "response.approve" if str(action) == "approve" else "response.execute",
            "target": proof.get("asset") or row.get("asset") or "",
            "target_type": "asset",
            "result": "success" if row.get("ok", True) else "failed",
            "case_id": proof.get("case_id") or row.get("case_id") or "",
            "source": "response",
            "severity": "medium",
            "details": row,
        })
    return rows


def collect_events(limit: int = 300) -> List[Dict[str, Any]]:
    candidates = []
    for root in _data_roots():
        for name, source in [
            ("audit_events.jsonl", "governance"),
            ("response_audit.jsonl", "response"),
            ("response_state.jsonl", "response"),
            ("active_response_audit.jsonl", "active-response"),
            ("watchlist.jsonl", "watchlist"),
            ("rules_audit.jsonl", "rules"),
            ("evidence_exports.jsonl", "evidence"),
        ]:
            p = root / name
            if p.exists():
                candidates.extend(_norm(x, source) for x in _read_jsonl(p, source))
        candidates.extend(_response_state_events(root))
        candidates.extend(_response_proof_events(root))
    candidates.sort(key=lambda x: str(x.get("time") or ""), reverse=True)
    return candidates[:limit]


@router.get("/events")
def audit_events(limit: int = Query(300, ge=1, le=1000), _user: Dict[str, Any] = Depends(require_user)):
    rows = collect_events(limit=limit)
    return {"ok": True, "generated_at": _now(), "items": rows, "total": len(rows)}


@router.get("/summary")
def audit_summary(_user: Dict[str, Any] = Depends(require_user)):
    rows = collect_events(limit=1000)
    by_source = Counter(str(x.get("source") or "unknown") for x in rows)
    by_result = Counter(str(x.get("result") or "unknown") for x in rows)
    return {
        "ok": True,
        "generated_at": _now(),
        "total": len(rows),
        "by_source": dict(by_source),
        "by_result": dict(by_result),
        "latest_time": rows[0].get("time") if rows else None,
    }
