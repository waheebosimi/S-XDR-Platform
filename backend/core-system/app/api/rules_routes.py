from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.api.auth_deps import actor_from_user, require_permission
try:
    from app.api.settings_routes import append_audit, _publish_event
except Exception:
    def append_audit(*args, **kwargs):  # type: ignore
        return None
    def _publish_event(*args, **kwargs):  # type: ignore
        return None

router = APIRouter(prefix="/rules", tags=["rules"])


def _rules_dir() -> Path:
    path = Path(os.getenv("SXDR_RULES_DIR", "/app/data/rules"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(value: str) -> str:
    clean = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in value.strip().lower())
    clean = "-".join(part for part in clean.split("-") if part)
    return clean[:80] or "rule"


def _rule_path(rule_id: str) -> Path:
    return _rules_dir() / f"{_slug(rule_id)}.yaml"


def _read_yaml(path: Path) -> Dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        return {"id": path.stem, "enabled": False, "error": str(exc), "raw": path.read_text(encoding="utf-8", errors="ignore")}


ALLOWED_RULE_SOURCES = {"wazuh", "suricata", "both", "any"}
ALLOWED_RULE_SEVERITIES = {"low", "medium", "high", "critical"}
ALLOWED_RULE_CATEGORIES = {"authentication", "file_integrity", "network", "malware", "compliance", "endpoint", "custom"}
ALLOWED_CONDITION_TYPES = {"contains", "equals", "regex", "severity_at_least", "source_is", "asset_is"}
ALLOWED_CONDITION_FIELDS = {"rule.description", "rule.id", "src_ip", "dest_ip", "agent.name", "signature", "classification"}
ALLOWED_RESPONSE_ACTIONS = {
    "",
    "none",
    "check_agent",
    "collect_evidence",
    "add_watchlist",
    "run_full_scan",
    "block_ip",
    "isolate_endpoint",
}


def _validate_rule(data: Dict[str, Any], *, strict: bool = False) -> List[str]:
    errors: List[str] = []
    if not data.get("id"):
        errors.append("missing id")
    if not data.get("name_ar") and not data.get("title_ar") and not data.get("name"):
        errors.append("missing rule name")
    source = str(data.get("source") or "").lower()
    if strict and not source:
        errors.append("missing source")
    if source and source not in ALLOWED_RULE_SOURCES:
        errors.append("invalid source")
    severity = str(data.get("severity") or "medium").lower()
    if severity not in ALLOWED_RULE_SEVERITIES:
        errors.append("invalid severity")
    category = str(data.get("category") or "custom").lower()
    if category not in ALLOWED_RULE_CATEGORIES:
        errors.append("invalid category")
    response_action = str(data.get("response_action") or "").lower()
    if response_action not in ALLOWED_RESPONSE_ACTIONS:
        errors.append("invalid response action")
    conditions = data.get("conditions")
    if conditions is not None and not isinstance(conditions, list):
        errors.append("conditions must be a list")
    if strict and not conditions:
        errors.append("at least one condition is required")
    if isinstance(conditions, list):
        for idx, condition in enumerate(conditions):
            if not isinstance(condition, dict):
                errors.append(f"condition {idx + 1} must be an object")
                continue
            ctype = str(condition.get("type") or condition.get("condition_type") or "").lower()
            field = str(condition.get("field") or "").lower()
            value = condition.get("value")
            if strict:
                if ctype not in ALLOWED_CONDITION_TYPES:
                    errors.append(f"condition {idx + 1} has invalid type")
                if field not in ALLOWED_CONDITION_FIELDS:
                    errors.append(f"condition {idx + 1} has invalid field")
                if value is None or str(value).strip() == "":
                    errors.append(f"condition {idx + 1} is missing value")
    actions = data.get("actions")
    if actions is not None and not isinstance(actions, list):
        errors.append("actions must be a list")
    return errors


def _annotate_rule_safety(data: Dict[str, Any]) -> None:
    action = str(data.get("response_action") or "").lower()
    if action == "isolate_endpoint":
        data["safety_level"] = "dangerous"
        data["requires_approval"] = True
        data["requires_confirmation"] = True
    elif action in {"block_ip", "run_full_scan"}:
        data["safety_level"] = "guarded"
        data["requires_approval"] = True
    elif action in {"check_agent", "collect_evidence", "add_watchlist"}:
        data["safety_level"] = "safe"
        data.setdefault("requires_approval", False)
    else:
        data["safety_level"] = "none"
        data.setdefault("requires_approval", False)


def _seed_rules() -> None:
    if list(_rules_dir().glob("*.yaml")):
        return
    examples = [
        {
            "id": "host-network-hybrid-suspicion",
            "name_ar": "ربط سلوك جهاز مع نشاط شبكة مشبوه",
            "enabled": True,
            "severity": "high",
            "description_ar": "ينشئ قضية عندما يظهر مؤشر من Wazuh ومؤشر شبكي من Suricata لنفس الأصل أو النافذة الزمنية.",
            "conditions": [
                {"source": "wazuh", "min_severity": 5},
                {"source": "suricata", "event_type": "alert"},
            ],
            "correlation": {"window_minutes": 10, "keys": ["agent", "src_ip", "dest_ip"]},
            "actions": [{"type": "recommend", "action": "investigate_endpoint"}],
            "mitre": ["T1040", "T1014"],
        },
        {
            "id": "rootkit-watch-recommendation",
            "name_ar": "اشتباه Rootkit أو تعديل عميق",
            "enabled": True,
            "severity": "critical",
            "description_ar": "يرفع أولوية القضية عند ظهور مؤشرات Rootcheck أو rootkit من Wazuh.",
            "conditions": [{"source": "wazuh", "contains": ["rootcheck", "rootkit"]}],
            "actions": [{"type": "recommend", "action": "add_watchlist", "target_type": "agent"}],
            "mitre": ["T1014"],
        },
    ]
    for rule in examples:
        _rule_path(str(rule["id"])).write_text(yaml.safe_dump(rule, allow_unicode=True, sort_keys=False), encoding="utf-8")


class RuleBody(BaseModel):
    id: Optional[str] = None
    content: Optional[str] = Field(None, description="YAML rule content")
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = True
    severity: Optional[str] = "medium"
    source: Optional[str] = None
    category: Optional[str] = "custom"
    tags: List[str] = Field(default_factory=list)
    conditions: List[Dict[str, Any]] = Field(default_factory=list)
    recommendation: Optional[str] = ""
    response_action: Optional[str] = ""
    risk_delta: int = 0
    confidence_delta: int = 0


class RuleTestBody(BaseModel):
    content: Optional[str] = None
    rule: Dict[str, Any] = Field(default_factory=dict)
    sample_event: Dict[str, Any] = Field(default_factory=dict)


def _rule_from_body(body: RuleBody, actor: str = "") -> Dict[str, Any]:
    if body.content:
        try:
            data = yaml.safe_load(body.content) or {}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"invalid yaml: {exc}")
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="rule must be a YAML object")
    else:
        data = {
            "id": body.id,
            "name": body.name,
            "description": body.description,
            "enabled": body.enabled,
            "severity": body.severity,
            "source": body.source,
            "category": body.category,
            "tags": body.tags,
            "conditions": body.conditions,
            "recommendation": body.recommendation,
            "response_action": body.response_action,
            "risk_delta": body.risk_delta,
            "confidence_delta": body.confidence_delta,
        }
    data["id"] = str(body.id or data.get("id") or hashlib.sha1(yaml.safe_dump(data, allow_unicode=True).encode("utf-8")).hexdigest()[:12])
    if actor:
        data.setdefault("created_by", actor)
        data["updated_by"] = actor
    data.setdefault("created_at", _now_iso())
    data["updated_at"] = _now_iso()
    _annotate_rule_safety(data)
    return data


def _summary(data: Dict[str, Any], path: Path) -> Dict[str, Any]:
    errors = _validate_rule(data)
    return {
        "id": data.get("id") or path.stem,
        "name": data.get("name") or data.get("name_ar") or data.get("title_ar") or path.stem,
        "description": data.get("description") or data.get("description_ar") or "",
        "enabled": bool(data.get("enabled", True)) and not errors,
        "severity": data.get("severity") or "medium",
        "source": data.get("source") or "any",
        "category": data.get("category") or "",
        "tags": data.get("tags") or [],
        "conditions": data.get("conditions") or [],
        "recommendation": data.get("recommendation") or data.get("recommended_action_ar") or "",
        "response_action": data.get("response_action") or "",
        "risk_delta": data.get("risk_delta") or 0,
        "confidence_delta": data.get("confidence_delta") or 0,
        "created_by": data.get("created_by"),
        "updated_by": data.get("updated_by"),
        "created_at": data.get("created_at"),
        "updated_at": data.get("updated_at") or datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
        "mitre": data.get("mitre") or [],
        "errors": errors,
    }


@router.get("")
def list_rules(
    q: str = Query("", description="filter text"),
    source: str = Query("", description="source filter"),
    enabled: str = Query("", description="true/false"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    _seed_rules()
    rows = []
    for path in sorted(_rules_dir().glob("*.yaml")):
        data = _read_yaml(path)
        rows.append(_summary(data, path))
    if q:
        needle = q.lower()
        rows = [x for x in rows if needle in yaml.safe_dump(x, allow_unicode=True).lower()]
    if source:
        rows = [x for x in rows if str(x.get("source") or "").lower() == source.lower()]
    if enabled in {"true", "false"}:
        want = enabled == "true"
        rows = [x for x in rows if bool(x.get("enabled")) == want]
    total = len(rows)
    start = (page - 1) * page_size
    return {"rules": rows[start:start + page_size], "items": rows[start:start + page_size], "total": total, "page": page, "page_size": page_size}


@router.get("/{rule_id}")
def get_rule(rule_id: str):
    path = _rule_path(rule_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="rule not found")
    data = _read_yaml(path)
    return {"rule": data, "content": path.read_text(encoding="utf-8"), "errors": _validate_rule(data)}


@router.post("")
def save_rule(body: RuleBody, user=Depends(require_permission("manage_rules"))):
    actor = actor_from_user(user)
    data = _rule_from_body(body, actor=actor)
    rule_id = str(data["id"])
    strict = True
    errors = _validate_rule(data, strict=strict)
    if errors:
        raise HTTPException(status_code=400, detail={"message": "invalid rule", "errors": errors})
    path = _rule_path(str(rule_id))
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    append_audit("rules.create", actor=actor, target=str(rule_id), target_type="rule", result="success", details={"errors": errors}, severity="medium")
    _publish_event("rules_updated", {"id": str(rule_id), "source": "rules", "summary": "rule created", "payload": {"id": str(rule_id), "action": "create"}})
    return {"ok": True, "id": str(rule_id), "errors": errors, "rule": data}


@router.patch("/{rule_id}")
def update_rule(rule_id: str, body: Dict[str, Any] = Body(default_factory=dict), user=Depends(require_permission("manage_rules"))):
    actor = actor_from_user(user)
    path = _rule_path(rule_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="rule not found")
    data = _read_yaml(path)
    patch = body.get("rule") if isinstance(body.get("rule"), dict) else body
    data.update({k: v for k, v in patch.items() if k not in {"id", "created_at", "created_by"}})
    data["id"] = data.get("id") or rule_id
    data["updated_by"] = actor
    data["updated_at"] = _now_iso()
    _annotate_rule_safety(data)
    errors = _validate_rule(data, strict=True)
    if errors:
        raise HTTPException(status_code=400, detail={"message": "invalid rule", "errors": errors})
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    append_audit("rules.update", actor=actor, target=rule_id, target_type="rule", result="success", details={"changed_keys": sorted(patch.keys()), "errors": errors}, severity="medium")
    _publish_event("rules_updated", {"id": rule_id, "source": "rules", "summary": "rule updated", "payload": {"id": rule_id, "action": "update", "changed_keys": sorted(patch.keys())}})
    return {"ok": True, "id": rule_id, "errors": errors, "rule": data}


@router.delete("/{rule_id}")
def delete_rule(rule_id: str, user=Depends(require_permission("manage_rules"))):
    path = _rule_path(rule_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="rule not found")
    path.unlink()
    append_audit("rules.delete", actor=actor_from_user(user), target=rule_id, target_type="rule", result="success", severity="medium")
    _publish_event("rules_updated", {"id": rule_id, "source": "rules", "summary": "rule deleted", "payload": {"id": rule_id, "action": "delete"}})
    return {"ok": True, "id": rule_id}


@router.post("/{rule_id}/enable")
def enable_rule(rule_id: str, user=Depends(require_permission("manage_rules"))):
    return update_rule(rule_id, {"enabled": True}, user)


@router.post("/{rule_id}/disable")
def disable_rule(rule_id: str, user=Depends(require_permission("manage_rules"))):
    return update_rule(rule_id, {"enabled": False}, user)


@router.post("/{rule_id}/clone")
def clone_rule(rule_id: str, user=Depends(require_permission("manage_rules"))):
    actor = actor_from_user(user)
    path = _rule_path(rule_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="rule not found")
    data = _read_yaml(path)
    new_id = f"{rule_id}-copy"
    data["id"] = new_id
    data["name"] = f"{data.get('name') or data.get('name_ar') or rule_id} نسخة"
    data["created_by"] = actor
    data["updated_by"] = actor
    data["created_at"] = _now_iso()
    data["updated_at"] = _now_iso()
    _rule_path(new_id).write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    append_audit("rules.clone", actor=actor, target=new_id, target_type="rule", result="success", details={"source_rule": rule_id}, severity="low")
    _publish_event("rules_updated", {"id": new_id, "source": "rules", "summary": "rule cloned", "payload": {"id": new_id, "action": "clone", "source_rule": rule_id}})
    return {"ok": True, "id": new_id, "rule": data}


@router.post("/test")
def test_rule(body: RuleTestBody, _user=Depends(require_permission("manage_rules"))):
    try:
        data = yaml.safe_load(body.content) if body.content else body.rule
        data = data or {}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid yaml: {exc}")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="rule must be a YAML object")
    data.setdefault("id", "dry-run")
    errors = _validate_rule(data, strict=True)
    sample_blob = yaml.safe_dump(body.sample_event, allow_unicode=True).lower()
    score = 0
    reasons: List[str] = []
    for condition in data.get("conditions") or []:
        if not isinstance(condition, dict):
            continue
        source = str(condition.get("source") or "").lower()
        if source and source in sample_blob:
            score += 1
            reasons.append(f"matched source {source}")
        ctype = str(condition.get("type") or "").lower()
        field = str(condition.get("field") or "").lower()
        value = str(condition.get("value") or "").lower()
        field_value = str(body.sample_event.get(field) or "").lower() if field else ""
        if ctype == "contains" and value and value in field_value:
            score += 1
            reasons.append(f"matched {field}")
        elif ctype == "equals" and value and value == field_value:
            score += 1
            reasons.append(f"matched {field}")
        elif ctype in {"source_is", "asset_is"} and value and value in sample_blob:
            score += 1
            reasons.append(f"matched {ctype}")
        for text in condition.get("contains") or []:
            if str(text).lower() in sample_blob:
                score += 1
                reasons.append(f"matched text {text}")
    return {"ok": not errors, "errors": errors, "matched": score > 0, "score": score, "reasons": reasons}
