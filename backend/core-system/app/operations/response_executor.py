from __future__ import annotations

from typing import Any, Dict, List, Optional
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json

EXECUTOR_VERSION = "sxdr.response_executor.v1"

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
INDEX_FILE = DATA_DIR / "operations_standard_index.json"
PROOF_FILE = DATA_DIR / "response_execution_proofs.jsonl"
EVIDENCE_DIR = DATA_DIR / "evidence"
WATCHLIST_FILE = DATA_DIR / "governance" / "watchlist_registry.json"

SAFE_ACTIONS = {"check_agent", "collect_evidence", "add_watchlist", "remove_watchlist"}
KNOWN_ACTIONS = {
    "check_agent",
    "collect_evidence",
    "add_watchlist",
    "remove_watchlist",
    "run_full_scan",
    "block_ip",
    "isolate_endpoint",
}

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def s(v: Any, default: str = "") -> str:
    if v is None:
        return default
    return str(v)

def n(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default

def read_json(path: Path, default: Any) -> Any:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default

def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

def append_jsonl(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")

def load_index() -> Dict[str, Any]:
    data = read_json(INDEX_FILE, {})
    return data if isinstance(data, dict) else {}

def find_response(index: Dict[str, Any], decision_id: str) -> Optional[Dict[str, Any]]:
    rows = index.get("response") or []
    if not isinstance(rows, list):
        return None
    for r in rows:
        if isinstance(r, dict) and s(r.get("id")) == s(decision_id):
            return dict(r)
    return None

def parse_generated_decision_id(decision_id: str) -> tuple[str, str]:
    text = s(decision_id)
    if not text.startswith("resp-"):
        return "", ""
    rest = text[5:]
    for action in sorted(KNOWN_ACTIONS, key=len, reverse=True):
        suffix = "-" + action
        if rest.endswith(suffix):
            return rest[: -len(suffix)], action
    return rest, ""

def find_generated_response(index: Dict[str, Any], decision_id: str) -> Optional[Dict[str, Any]]:
    case_id, action = parse_generated_decision_id(decision_id)
    if not case_id or not action:
        return None
    case = find_case(index, case_id)
    if not case:
        return None

    rec: Dict[str, Any] = {}
    for item in case.get("recommended_responses") or []:
        if isinstance(item, dict) and s(item.get("action")) == action:
            rec = item
            break

    safety = s(rec.get("safety_level"), "safe")
    requires_approval = bool(rec.get("requires_approval") or safety in {"guarded", "dangerous"})
    return {
        "id": decision_id,
        "decision_id": decision_id,
        "case_id": case_id,
        "asset": case.get("asset"),
        "action": action,
        "action_label_ar": rec.get("label_ar") or rec.get("title_ar"),
        "title_ar": rec.get("label_ar") or rec.get("title_ar") or "استجابة مقترحة",
        "reason_ar": rec.get("reason_ar") or case.get("case_reason_ar") or case.get("title_ar"),
        "origin": "generated_from_operations_response",
        "status": "pending_approval" if requires_approval else "ready",
        "risk": n(case.get("risk_score")),
        "risk_level": case.get("risk_level"),
        "case_type": case.get("case_type"),
        "safety_level": safety,
        "requires_approval": requires_approval,
        "rollback_supported": bool(rec.get("rollback_supported")),
        "rollback_action": rec.get("rollback_action") or "",
        "executor": rec.get("executor") or "sxdr_core",
        "updated_at": case.get("updated_at") or now_iso(),
    }

def find_case(index: Dict[str, Any], case_id: str) -> Optional[Dict[str, Any]]:
    rows = index.get("cases") or []
    if not isinstance(rows, list):
        return None
    for c in rows:
        if isinstance(c, dict) and s(c.get("id") or c.get("case_id")) == s(case_id):
            return dict(c)
    return None

def related_groups(index: Dict[str, Any], case: Dict[str, Any]) -> List[Dict[str, Any]]:
    ids = {s(x) for x in (case.get("group_ids") or []) if x}
    out: List[Dict[str, Any]] = []
    for g in index.get("groups") or []:
        if not isinstance(g, dict):
            continue
        if s(g.get("group_id") or g.get("id")) in ids:
            out.append(g)
    return out

def inventory_for_asset(index: Dict[str, Any], asset: str) -> Dict[str, Any]:
    inv = index.get("inventory") or {}
    asset = s(asset)

    if isinstance(inv, dict):
        if isinstance(inv.get(asset), dict):
            return dict(inv.get(asset))
        for key, val in inv.items():
            if isinstance(val, dict) and s(val.get("asset") or val.get("name") or key) == asset:
                return dict(val)

    if isinstance(inv, list):
        for val in inv:
            if isinstance(val, dict) and s(val.get("asset") or val.get("name")) == asset:
                return dict(val)

    return {}

def load_watchlist() -> Dict[str, Any]:
    data = read_json(WATCHLIST_FILE, {"type": "watchlist_registry", "items": []})
    if isinstance(data, list):
        return {"type": "watchlist_registry", "items": data}
    if isinstance(data, dict):
        data.setdefault("type", "watchlist_registry")
        data.setdefault("items", [])
        if not isinstance(data.get("items"), list):
            data["items"] = []
        return data
    return {"type": "watchlist_registry", "items": []}

def save_watchlist(data: Dict[str, Any]) -> None:
    write_json(WATCHLIST_FILE, data)

def update_decision_state(decision_id: str, decision: Dict[str, Any], status: str, result: Dict[str, Any], actor: str, reason: str) -> None:
    try:
        from app.operations import stabilizer_engine as st

        state = st.read_state()
        if not isinstance(state, dict):
            state = {}
        decisions = state.setdefault("decisions", {})
        if not isinstance(decisions, dict):
            decisions = {}
            state["decisions"] = decisions

        existing = decisions.get(decision_id, {})
        if not isinstance(existing, dict):
            existing = {}

        audit = existing.get("audit")
        if not isinstance(audit, list):
            audit = []

        audit.append({
            "at": now_iso(),
            "actor": actor,
            "reason": reason,
            "status": status,
            "result_summary": result.get("summary_ar") or result.get("message") or "",
        })

        existing.update({
            "id": decision_id,
            "case_id": decision.get("case_id"),
            "asset": decision.get("asset"),
            "action": decision.get("action"),
            "status": status,
            "updated_at": now_iso(),
            "actor": actor,
            "reason": reason,
            "result": result,
            "audit": audit[-20:],
        })

        decisions[decision_id] = existing
        st.write_state(state)

        try:
            st.append_audit({
                "type": "response_execution",
                "decision_id": decision_id,
                "case_id": decision.get("case_id"),
                "asset": decision.get("asset"),
                "action": decision.get("action"),
                "status": status,
                "actor": actor,
                "reason": reason,
                "result": result,
                "at": now_iso(),
            })
        except Exception:
            pass

    except Exception:
        pass

def proof_base(decision: Dict[str, Any], action: str, actor: str, reason: str) -> Dict[str, Any]:
    return {
        "executor_version": EXECUTOR_VERSION,
        "executed_at": now_iso(),
        "decision_id": decision.get("id"),
        "case_id": decision.get("case_id"),
        "asset": decision.get("asset"),
        "action": action,
        "actor": actor,
        "reason": reason,
    }

def execute_check_agent(index: Dict[str, Any], case: Dict[str, Any], decision: Dict[str, Any], actor: str, reason: str) -> Dict[str, Any]:
    asset = s(decision.get("asset") or case.get("asset"))
    inv = inventory_for_asset(index, asset)

    groups = related_groups(index, case)
    sources = sorted({s(src) for g in groups for src in (g.get("sources") or [g.get("source")]) if src})

    proof = proof_base(decision, "check_agent", actor, reason)
    proof.update({
        "method": "operations_index_inventory",
        "asset_found": bool(inv or groups),
        "sources": sources,
        "inventory": inv,
        "evidence_groups": len(groups),
        "last_seen": inv.get("last_seen") or case.get("updated_at") or "",
    })

    return {
        "ok": True,
        "summary_ar": "تم فحص حالة الأصل من فهرس العمليات وسياق الأدلة المتاح.",
        "proof": proof,
    }

def execute_collect_evidence(index: Dict[str, Any], case: Dict[str, Any], decision: Dict[str, Any], actor: str, reason: str) -> Dict[str, Any]:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    groups = related_groups(index, case)
    evidence = {
        "type": "sxdr_case_evidence_bundle",
        "generated_at": now_iso(),
        "executor_version": EXECUTOR_VERSION,
        "decision": decision,
        "case": case,
        "groups": groups,
        "samples_count": sum(len(g.get("samples") or []) for g in groups),
    }

    seed = f"{decision.get('id')}|{now_iso()}"
    name = "evidence_" + hashlib.sha1(seed.encode()).hexdigest()[:16] + ".json"
    path = EVIDENCE_DIR / name
    write_json(path, evidence)

    proof = proof_base(decision, "collect_evidence", actor, reason)
    proof.update({
        "method": "local_evidence_bundle",
        "evidence_file": str(path),
        "groups": len(groups),
        "samples_count": evidence["samples_count"],
    })

    return {
        "ok": True,
        "summary_ar": "تم جمع حزمة أدلة محلية مرتبطة بالقضية.",
        "proof": proof,
    }

def execute_add_watchlist(index: Dict[str, Any], case: Dict[str, Any], decision: Dict[str, Any], actor: str, reason: str) -> Dict[str, Any]:
    reg = load_watchlist()
    items = reg.setdefault("items", [])

    asset = s(decision.get("asset") or case.get("asset"))
    case_id = s(decision.get("case_id"))
    value = asset
    wtype = "asset"

    wid_seed = f"{wtype}|{value}|{case_id}"
    wid = "watch-" + hashlib.sha1(wid_seed.encode()).hexdigest()[:20]

    existing = None
    for item in items:
        if isinstance(item, dict) and item.get("id") == wid:
            existing = item
            break

    record = existing or {
        "id": wid,
        "type": wtype,
        "value": value,
        "display_name": value,
        "created_at": now_iso(),
        "hit_count": 0,
    }

    record.update({
        "active": True,
        "source": "response_executor",
        "case_id": case_id,
        "decision_id": decision.get("id"),
        "risk_score": decision.get("risk"),
        "risk_level": decision.get("risk_level"),
        "reason_ar": reason or decision.get("reason_ar") or case.get("case_reason_ar") or "إضافة للمراقبة من استجابة القضية.",
        "created_by": actor,
        "updated_at": now_iso(),
        "verification": {
            "last_checked_at": now_iso(),
            "result": "watchlist_record_active",
            "case_type": case.get("case_type"),
        },
        "permissions": {
            "can_remove_roles": ["admin", "responder"],
            "can_add_roles": ["admin", "responder"],
        },
    })

    if existing is None:
        items.append(record)

    save_watchlist(reg)

    proof = proof_base(decision, "add_watchlist", actor, reason)
    proof.update({
        "method": "watchlist_registry",
        "watchlist_file": str(WATCHLIST_FILE),
        "watch_id": wid,
        "value": value,
        "type": wtype,
    })

    return {
        "ok": True,
        "summary_ar": "تمت إضافة الأصل إلى قائمة المراقبة.",
        "proof": proof,
    }

def execute_remove_watchlist(index: Dict[str, Any], case: Dict[str, Any], decision: Dict[str, Any], actor: str, reason: str) -> Dict[str, Any]:
    reg = load_watchlist()
    items = reg.setdefault("items", [])

    asset = s(decision.get("asset") or case.get("asset"))
    case_id = s(decision.get("case_id"))

    changed = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        if s(item.get("value")) == asset and s(item.get("case_id")) == case_id and item.get("active", True):
            item["active"] = False
            item["removed_at"] = now_iso()
            item["removed_by"] = actor
            item["remove_reason"] = reason
            changed += 1

    save_watchlist(reg)

    proof = proof_base(decision, "remove_watchlist", actor, reason)
    proof.update({
        "method": "watchlist_registry",
        "watchlist_file": str(WATCHLIST_FILE),
        "value": asset,
        "deactivated": changed,
    })

    return {
        "ok": True,
        "summary_ar": "تمت إزالة الأصل من قائمة المراقبة." if changed else "لم يتم العثور على عنصر مراقبة نشط مطابق؛ لا يوجد تغيير.",
        "proof": proof,
    }

def execute_response(decision_id: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = body or {}
    actor = s(body.get("actor") or body.get("user") or "system")
    reason = s(body.get("reason") or body.get("note") or "")

    index = load_index()
    decision = find_response(index, decision_id)
    if not decision:
        decision = find_generated_response(index, decision_id)
    if not decision:
        return {
            "ok": False,
            "status_code": 404,
            "detail": "response decision not found",
            "decision_id": decision_id,
        }

    case = find_case(index, s(decision.get("case_id"))) or {}
    requested_mode = s(body.get("mode") or body.get("operation")).lower()
    action = s(decision.get("action"))

    if requested_mode == "rollback" or s(body.get("action")).lower() == "rollback":
        if not decision.get("rollback_supported"):
            result = {
                "ok": False,
                "summary_ar": "هذا الإجراء لا يدعم التراجع.",
                "proof": proof_base(decision, "rollback", actor, reason),
            }
            update_decision_state(decision_id, decision, "rollback_not_supported", result, actor, reason)
            append_jsonl(PROOF_FILE, result)
            return {"ok": False, "decision_id": decision_id, "status": "rollback_not_supported", "result": result}

        action = s(decision.get("rollback_action"))
        if not action:
            result = {
                "ok": False,
                "summary_ar": "لا يوجد rollback_action معرف لهذا القرار.",
                "proof": proof_base(decision, "rollback", actor, reason),
            }
            update_decision_state(decision_id, decision, "rollback_missing", result, actor, reason)
            append_jsonl(PROOF_FILE, result)
            return {"ok": False, "decision_id": decision_id, "status": "rollback_missing", "result": result}

    safety = s(decision.get("safety_level"), "safe")
    requires_approval = bool(decision.get("requires_approval"))

    if action not in SAFE_ACTIONS or safety in {"guarded", "dangerous"} or requires_approval:
        result = {
            "ok": False,
            "summary_ar": "لم يتم تنفيذ الإجراء لأنه يتطلب اعتمادًا أو executor غير مفعّل بعد.",
            "proof": {
                **proof_base(decision, action, actor, reason),
                "safety_level": safety,
                "requires_approval": requires_approval,
                "executor": decision.get("executor"),
                "blocked_reason": "guarded_or_dangerous_action_not_enabled",
            },
        }
        update_decision_state(decision_id, decision, "pending_approval", result, actor, reason)
        append_jsonl(PROOF_FILE, result)
        return {
            "ok": False,
            "decision_id": decision_id,
            "action": action,
            "status": "pending_approval",
            "requires_approval": True,
            "result": result,
        }

    if action == "check_agent":
        result = execute_check_agent(index, case, decision, actor, reason)
    elif action == "collect_evidence":
        result = execute_collect_evidence(index, case, decision, actor, reason)
    elif action == "add_watchlist":
        result = execute_add_watchlist(index, case, decision, actor, reason)
    elif action == "remove_watchlist":
        result = execute_remove_watchlist(index, case, decision, actor, reason)
    else:
        result = {
            "ok": False,
            "summary_ar": "إجراء غير مدعوم في منفذ الاستجابة الآمن.",
            "proof": proof_base(decision, action, actor, reason),
        }

    status = "executed" if result.get("ok") else "failed"
    update_decision_state(decision_id, decision, status, result, actor, reason)
    append_jsonl(PROOF_FILE, result)

    return {
        "ok": bool(result.get("ok")),
        "decision_id": decision_id,
        "action": action,
        "status": status,
        "executor_version": EXECUTOR_VERSION,
        "result": result,
    }

def approve_response(decision_id: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    body = body or {}
    actor = s(body.get("actor") or body.get("user") or "system")
    reason = s(body.get("reason") or body.get("note") or "")
    index = load_index()
    decision = find_response(index, decision_id) or find_generated_response(index, decision_id)
    if not decision:
        return {
            "ok": False,
            "status_code": 404,
            "detail": "response decision not found",
            "decision_id": decision_id,
        }
    result = {
        "ok": True,
        "summary_ar": "تم اعتماد قرار الاستجابة وحفظ حالته.",
        "proof": proof_base(decision, "approve", actor, reason),
    }
    update_decision_state(decision_id, decision, "approved", result, actor, reason)
    append_jsonl(PROOF_FILE, result)
    out = dict(decision)
    out.update({"status": "approved", "updated_at": now_iso(), "approved_by": actor, "approved_at": now_iso(), "result": result})
    return {"ok": True, "decision_id": decision_id, "status": "approved", "decision": out, "result": result}
