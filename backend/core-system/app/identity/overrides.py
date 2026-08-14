from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_PATH = "/app/data/identity/asset_overrides.json"


def _path() -> Path:
    return Path(os.getenv("SXDR_IDENTITY_OVERRIDES_PATH", DEFAULT_PATH))


def _candidate_paths() -> List[Path]:
    paths = [_path()]
    for raw in (
        "/app/data/identity/asset_overrides.json",
        "data/identity/asset_overrides.json",
        "backend/core-system/data/identity/asset_overrides.json",
    ):
        fp = Path(raw)
        if fp not in paths:
            paths.append(fp)
    return paths


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_str(value: Any) -> str:
    return str(value or "").strip()


def _unique(values: List[Any]) -> List[str]:
    out: List[str] = []
    for value in values:
        text = _safe_str(value)
        if text and text not in out:
            out.append(text)
    return out


def _default_payload() -> Dict[str, Any]:
    return {
        "version": 1,
        "updated_at": now_iso(),
        "assets": [],
    }


def load_overrides() -> Dict[str, Any]:
    path = next((fp for fp in _candidate_paths() if fp.exists()), None)
    if path is None:
        return _default_payload()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _default_payload()
        assets = data.get("assets")
        if not isinstance(assets, list):
            data["assets"] = []
        data.setdefault("version", 1)
        data.setdefault("updated_at", now_iso())
        return data
    except Exception:
        return _default_payload()


def save_overrides(payload: Dict[str, Any]) -> Dict[str, Any]:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload["version"] = int(payload.get("version") or 1)
    payload["updated_at"] = now_iso()
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def list_assets() -> List[Dict[str, Any]]:
    data = load_overrides()
    assets = data.get("assets")
    return assets if isinstance(assets, list) else []


def upsert_asset(agent: str, ips: List[Any] | None = None, hostnames: List[Any] | None = None, notes: str = "", actor: str = "system") -> Dict[str, Any]:
    clean_agent = _safe_str(agent)
    if not clean_agent:
        raise ValueError("agent_required")

    data = load_overrides()
    assets = list_assets()
    existing = next((x for x in assets if _safe_str(x.get("agent")) == clean_agent), None)

    if existing is None:
        existing = {
            "agent": clean_agent,
            "ips": [],
            "hostnames": [],
            "notes": "",
            "source": "manual_override",
            "created_at": now_iso(),
            "created_by": actor or "system",
        }
        assets.append(existing)

    existing["ips"] = _unique([*(existing.get("ips") or []), *(ips or [])])
    existing["hostnames"] = _unique([*(existing.get("hostnames") or []), *(hostnames or [])])
    if _safe_str(notes):
        existing["notes"] = _safe_str(notes)
    existing["updated_at"] = now_iso()
    existing["updated_by"] = actor or "system"

    data["assets"] = assets
    save_overrides(data)
    return existing


def delete_asset(agent: str) -> bool:
    clean_agent = _safe_str(agent)
    data = load_overrides()
    before = list_assets()
    after = [x for x in before if _safe_str(x.get("agent")) != clean_agent]
    data["assets"] = after
    save_overrides(data)
    return len(after) != len(before)


def apply_overrides(asset_index: Dict[str, Any]) -> Dict[str, Any]:
    index = dict(asset_index or {})
    ip_to_agent = dict(index.get("ip_to_agent") or {})
    agent_to_ips_raw = index.get("agent_to_ips") or {}
    agent_to_ips: Dict[str, set[str]] = {}

    for agent, ips in agent_to_ips_raw.items():
        if isinstance(ips, list):
            agent_to_ips[str(agent)] = set(str(x) for x in ips if str(x or "").strip())
        elif isinstance(ips, set):
            agent_to_ips[str(agent)] = set(str(x) for x in ips if str(x or "").strip())
        else:
            agent_to_ips[str(agent)] = set()

    hostname_to_agent = dict(index.get("hostname_to_agent") or {})
    overrides = list_assets()

    for item in overrides:
        agent = _safe_str(item.get("agent"))
        if not agent:
            continue
        agent_to_ips.setdefault(agent, set())
        for ip in item.get("ips") or []:
            clean_ip = _safe_str(ip)
            if clean_ip:
                ip_to_agent[clean_ip] = agent
                agent_to_ips[agent].add(clean_ip)
        for hostname in item.get("hostnames") or []:
            clean_host = _safe_str(hostname).lower()
            if clean_host:
                hostname_to_agent[clean_host] = agent

    index["ip_to_agent"] = ip_to_agent
    index["agent_to_ips"] = {k: sorted(v) for k, v in agent_to_ips.items()}
    index["hostname_to_agent"] = hostname_to_agent
    index["manual_overrides"] = overrides
    return index
