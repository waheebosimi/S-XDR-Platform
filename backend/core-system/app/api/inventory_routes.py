from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query

router = APIRouter(tags=["inventory"])


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name, str(default)).strip().lower()
    return value in {"1", "true", "yes", "on"}


def _safe_get(d: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = d
    for key in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
        if cur is None:
            return default
    return cur


def _wazuh_base() -> str:
    return os.getenv("WAZUH_API_URL", "https://wazuh.manager:55000").rstrip("/")


def _wazuh_user() -> str:
    return os.getenv("WAZUH_API_USER", "")


def _wazuh_password() -> str:
    return os.getenv("WAZUH_API_PASSWORD", "")


def _wazuh_verify() -> bool:
    return _bool_env("WAZUH_API_VERIFY_TLS", False)


def _ssl_context():
    if _wazuh_verify():
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_get_text(url: str, headers: Optional[Dict[str, str]] = None) -> str:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=20, context=_ssl_context()) as resp:
      return resp.read().decode("utf-8", errors="ignore")


def _http_get_json(url: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    raw = _http_get_text(url, headers=headers)
    return json.loads(raw)


def _get_wazuh_token() -> str:
    base = _wazuh_base()
    user = _wazuh_user()
    password = _wazuh_password()

    auth_raw = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("utf-8")
    headers = {"Authorization": f"Basic {auth_raw}"}

    raw = _http_get_text(f"{base}/security/user/authenticate?raw=true", headers=headers)
    return raw.strip()


def _wazuh_get(path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    token = _get_wazuh_token()
    base = _wazuh_base()

    query = ""
    if params:
        encoded = urllib.parse.urlencode(params, doseq=True)
        query = f"?{encoded}"

    headers = {"Authorization": f"Bearer {token}"}
    return _http_get_json(f"{base}{path}{query}", headers=headers)


def _affected_items(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    data = payload.get("data")
    if isinstance(data, dict):
        items = data.get("affected_items")
        if isinstance(items, list):
            return items
    return []


def _find_agent_by_name(agent_name: str) -> Dict[str, Any]:
    payload = _wazuh_get(
        "/agents",
        params={
            "limit": 500,
            "select": "id,name,ip,status,lastKeepAlive,version,os.name,os.version,os.platform,os.arch",
        },
    )
    items = _affected_items(payload)

    for item in items:
        if str(item.get("name") or "").lower() == agent_name.lower():
            return item

    raise HTTPException(status_code=404, detail="agent not found")


def _first_item(path: str) -> Optional[Dict[str, Any]]:
    try:
        items = _affected_items(_wazuh_get(path))
        return items[0] if items else None
    except Exception:
        return None


def _items(path: str, limit: int = 10) -> List[Dict[str, Any]]:
    try:
        payload = _wazuh_get(path, params={"limit": limit})
        return _affected_items(payload)
    except Exception:
        return []


def _total_items(path: str) -> int:
    try:
        payload = _wazuh_get(path, params={"limit": 1})
        data = payload.get("data") or {}
        total = data.get("total_affected_items")
        if isinstance(total, int):
            return total
        return len(_affected_items(payload))
    except Exception:
        return 0


@router.get("/wazuh/agents/{agent_name}/inventory")
def wazuh_agent_inventory(agent_name: str, sample_limit: int = Query(10, ge=1, le=50)):
    agent = _find_agent_by_name(agent_name)
    agent_id = str(agent.get("id"))

    os_item = _first_item(f"/syscollector/{agent_id}/os")
    hardware_item = _first_item(f"/syscollector/{agent_id}/hardware")

    packages = _items(f"/syscollector/{agent_id}/packages", limit=sample_limit)
    ports = _items(f"/syscollector/{agent_id}/ports", limit=sample_limit)
    processes = _items(f"/syscollector/{agent_id}/processes", limit=sample_limit)

    packages_total = _total_items(f"/syscollector/{agent_id}/packages")
    ports_total = _total_items(f"/syscollector/{agent_id}/ports")
    processes_total = _total_items(f"/syscollector/{agent_id}/processes")

    return {
        "agent": {
            "id": agent_id,
            "name": agent.get("name"),
            "ip": agent.get("ip"),
            "status": agent.get("status"),
            "last_keepalive": agent.get("lastKeepAlive"),
            "version": agent.get("version"),
            "os_name": _safe_get(agent, "os", "name"),
            "os_version": _safe_get(agent, "os", "version"),
            "os_platform": _safe_get(agent, "os", "platform"),
            "os_arch": _safe_get(agent, "os", "arch"),
        },
        "os": os_item or {},
        "hardware": hardware_item or {},
        "counts": {
            "packages": packages_total,
            "ports": ports_total,
            "processes": processes_total,
        },
        "samples": {
            "packages": packages,
            "ports": ports,
            "processes": processes,
        },
    }
