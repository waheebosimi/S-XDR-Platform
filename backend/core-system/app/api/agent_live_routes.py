from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.request
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from app.services import ServiceContext

router = APIRouter(tags=["agent-live"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name, str(default)).strip().lower()
    return value in {"1", "true", "yes", "on"}


def _ssl_context():
    verify = _bool_env("WAZUH_API_VERIFY_TLS", False)
    if verify:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _base_url() -> str:
    return os.getenv("WAZUH_API_URL", "https://wazuh.manager:55000").rstrip("/")


def _user() -> str:
    return os.getenv("WAZUH_API_USER", "")


def _password() -> str:
    return os.getenv("WAZUH_API_PASSWORD", "")


def _request_text(path: str, method: str = "GET", data: bytes | None = None, headers: Optional[Dict[str, str]] = None) -> str:
    url = f"{_base_url()}{path}"
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=25, context=_ssl_context()) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def _get_token() -> str:
    basic = base64.b64encode(f"{_user()}:{_password()}".encode("utf-8")).decode("utf-8")
    text = _request_text(
        "/security/user/authenticate?raw=true",
        method="POST",
        headers={"Authorization": f"Basic {basic}"},
    )
    raw = text.strip()
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
            token = data.get("data", {}).get("token") or data.get("token")
            if token:
                return token
        except Exception:
            pass
    return raw


def _api_json(path: str, token: str) -> Dict[str, Any]:
    text = _request_text(path, headers={"Authorization": f"Bearer {token}"})
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text}


def _items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            aff = data.get("affected_items")
            if isinstance(aff, list):
                return aff
        aff = payload.get("affected_items")
        if isinstance(aff, list):
            return aff
    return []


def _first_item(payload: Any) -> Dict[str, Any]:
    arr = _items(payload)
    return arr[0] if arr else {}


def _safe_int(value: Any):
    try:
        if value in (None, ""):
            return None
        return int(float(value))
    except Exception:
        return None


def _agent_match(item: Dict[str, Any], agent_name: str) -> bool:
    target = str(agent_name or "").strip().lower()
    return target in {
        str(item.get("id") or "").lower(),
        str(item.get("name") or "").lower(),
        str(item.get("ip") or "").lower(),
    }


def _resolve_agent(token: str, agent_name: str) -> Dict[str, Any]:
    payload = _api_json("/agents?limit=500&select=id,name,ip,status,lastKeepAlive", token)
    items = _items(payload)
    for item in items:
      if _agent_match(item, agent_name):
        return item
    for item in items:
      if target_in(str(item.get("name") or ""), agent_name):
        return item
    return {}


def target_in(source: str, target: str) -> bool:
    return target.strip().lower() in source.strip().lower()


def _normalize_os(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": item.get("name") or item.get("os_name") or item.get("hostname"),
        "version": item.get("version") or item.get("os_version"),
        "platform": item.get("platform"),
        "arch": item.get("architecture") or item.get("arch"),
        "hostname": item.get("hostname"),
        "scan_time": item.get("scan", {}).get("time") if isinstance(item.get("scan"), dict) else item.get("scan_time"),
    }


def _normalize_hw(item: Dict[str, Any]) -> Dict[str, Any]:
    cpu = item.get("cpu", {}) if isinstance(item.get("cpu"), dict) else {}
    ram = item.get("ram", {}) if isinstance(item.get("ram"), dict) else {}
    board = item.get("board", {}) if isinstance(item.get("board"), dict) else {}
    return {
        "cpu_name": item.get("cpu_name") or cpu.get("name"),
        "cpu_cores": _safe_int(item.get("cpu_cores") or cpu.get("cores")),
        "cpu_mhz": _safe_int(item.get("cpu_mhz") or cpu.get("mhz")),
        "ram_total": _safe_int(item.get("ram_total") or ram.get("total")),
        "ram_free": _safe_int(item.get("ram_free") or ram.get("free")),
        "serial": item.get("board_serial") or item.get("serial") or board.get("serial"),
        "scan_time": item.get("scan", {}).get("time") if isinstance(item.get("scan"), dict) else item.get("scan_time"),
    }


def _normalize_pkg(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": item.get("name"),
        "version": item.get("version"),
        "vendor": item.get("vendor"),
        "architecture": item.get("architecture"),
    }


def _normalize_port(item: Dict[str, Any]) -> Dict[str, Any]:
    local = item.get("local", {}) if isinstance(item.get("local"), dict) else {}
    return {
        "protocol": item.get("protocol"),
        "local_ip": local.get("ip") or item.get("local_ip"),
        "local_port": _safe_int(local.get("port") or item.get("local_port")),
        "state": item.get("state"),
        "process": item.get("process") or item.get("process_name"),
        "pid": _safe_int(item.get("pid")),
    }


def _normalize_process(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "pid": _safe_int(item.get("pid")),
        "name": item.get("name"),
        "user": item.get("user"),
        "state": item.get("state"),
        "cmd": item.get("cmd") or item.get("command"),
        "args": item.get("argvs") or item.get("args"),
        "cpu": item.get("cpu"),
        "memory": item.get("memory"),
    }


def _candidate_services(processes: List[Dict[str, Any]], ports: List[Dict[str, Any]]) -> List[str]:
    names = set()
    for p in processes:
        name = str(p.get("name") or "").strip()
        if not name or name.startswith("["):
            continue
        if name.endswith("d") or name in {
            "ssh", "apache2", "nginx", "mysql", "postgres", "docker",
            "containerd", "redis-server", "suricata", "systemd-resolve",
            "cupsd", "wazuh-agentd", "wazuh-execd", "wazuh-analysisd"
        }:
            names.add(name)
    for p in ports:
        proc = str(p.get("process") or "").strip()
        if proc:
            names.add(proc)
    return sorted(names)[:12]


def _top_processes(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean = [p for p in processes if p.get("name")]
    return clean[:15]


def _listening_ports(ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean = [p for p in ports if p.get("local_port")]
    clean.sort(key=lambda x: (x.get("local_port") or 0))
    return clean[:20]


def _cache_key(ctx: ServiceContext, agent_name: str) -> str:
    return ctx.store.key(f"live-profile:{agent_name.strip().lower()}")


@router.get("/wazuh/agents/{agent_name}/live-profile")
def agent_live_profile(
    agent_name: str,
    force_refresh: bool = Query(False),
    ctx: ServiceContext = Depends(get_ctx),
):
    key = _cache_key(ctx, agent_name)
    if not force_refresh:
        raw = ctx.store.r.get(key)
        if raw:
            try:
                return json.loads(raw)
            except Exception:
                pass

    errors: List[str] = []

    try:
        token = _get_token()
    except Exception as exc:
        return {
            "agent": {"name": agent_name},
            "inventory": {},
            "errors": [f"token_error: {exc}"],
        }

    try:
        agent = _resolve_agent(token, agent_name)
    except Exception as exc:
        agent = {}
        errors.append(f"resolve_agent_error: {exc}")

    agent_id = str(agent.get("id") or agent_name)

    def safe_fetch(path: str):
        try:
            return _api_json(path, token)
        except Exception as exc:
            errors.append(f"fetch_error:{path}:{exc}")
            return {}

    os_payload = safe_fetch(f"/syscollector/{agent_id}/os")
    hw_payload = safe_fetch(f"/syscollector/{agent_id}/hardware")
    pkg_payload = safe_fetch(f"/syscollector/{agent_id}/packages?limit=200")
    port_payload = safe_fetch(f"/syscollector/{agent_id}/ports?limit=200")
    proc_payload = safe_fetch(f"/syscollector/{agent_id}/processes?limit=200")

    os_info = _normalize_os(_first_item(os_payload))
    hw_info = _normalize_hw(_first_item(hw_payload))
    packages = [_normalize_pkg(x) for x in _items(pkg_payload)]
    ports = [_normalize_port(x) for x in _items(port_payload)]
    processes = [_normalize_process(x) for x in _items(proc_payload)]

    ram_total = hw_info.get("ram_total")
    ram_free = hw_info.get("ram_free")
    ram_usage = None
    if ram_total and ram_free is not None and ram_total > 0:
        used = max(0, ram_total - ram_free)
        ram_usage = round((used / ram_total) * 100, 2)

    payload = {
        "agent": {
            "id": agent.get("id"),
            "name": agent.get("name") or agent_name,
            "ip": agent.get("ip"),
            "status": agent.get("status"),
            "last_seen": agent.get("lastKeepAlive"),
        },
        "inventory": {
            "os": os_info,
            "hardware": {
                **hw_info,
                "ram_usage": ram_usage,
            },
            "packages": packages,
            "ports": ports,
            "processes": processes,
            "running_summary": {
                "top_processes": _top_processes(processes),
                "candidate_services": _candidate_services(processes, ports),
                "listening_ports": _listening_ports(ports),
            },
        },
        "errors": errors,
    }

    try:
        ctx.store.r.setex(key, 8, json.dumps(payload, ensure_ascii=False))
    except Exception:
        pass

    return payload
