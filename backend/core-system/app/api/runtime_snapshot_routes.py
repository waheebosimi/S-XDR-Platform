from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, List

from fastapi import APIRouter, Depends

from app.services import ServiceContext

router = APIRouter(tags=["runtime-snapshot"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


def _mode() -> str:
    return os.getenv("SXDR_RUNTIME_SNAPSHOT_MODE", "fallback_from_live_profile").strip().lower()


def _script_path() -> str:
    return os.getenv("SXDR_RUNTIME_SNAPSHOT_SCRIPT", "/usr/local/bin/sxdr-runtime-snapshot")


def _run_script(agent_name: str) -> Dict[str, Any]:
    proc = subprocess.run(
        [_script_path(), agent_name],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return {
            "ok": False,
            "mode": "local_script",
            "stderr": proc.stderr.strip(),
            "stdout": proc.stdout.strip(),
            "returncode": proc.returncode,
        }
    try:
        data = json.loads(proc.stdout)
        return {"ok": True, "mode": "local_script", "data": data}
    except Exception as exc:
        return {
            "ok": False,
            "mode": "local_script",
            "stderr": f"invalid_json: {exc}",
            "stdout": proc.stdout.strip(),
            "returncode": 1,
        }


def _top_processes(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean = [p for p in processes if p.get("name")]
    return clean[:15]


def _listening_ports(ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean = [p for p in ports if p.get("local_port")]
    clean.sort(key=lambda x: (x.get("local_port") or 0))
    return clean[:20]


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


def _fallback(ctx: ServiceContext, agent_name: str) -> Dict[str, Any]:
    from app.api.agent_live_routes import agent_live_profile
    payload = agent_live_profile(agent_name=agent_name, force_refresh=False, ctx=ctx)
    inv = payload.get("inventory", {}) if isinstance(payload, dict) else {}
    hw = inv.get("hardware", {}) if isinstance(inv, dict) else {}

    raw_processes = inv.get("processes", []) if isinstance(inv.get("processes"), list) else []
    raw_ports = inv.get("ports", []) if isinstance(inv.get("ports"), list) else []
    running = inv.get("running_summary", {}) if isinstance(inv.get("running_summary"), dict) else {}

    top_processes = running.get("top_processes") if isinstance(running.get("top_processes"), list) and running.get("top_processes") else _top_processes(raw_processes)
    listening_ports = running.get("listening_ports") if isinstance(running.get("listening_ports"), list) and running.get("listening_ports") else _listening_ports(raw_ports)
    candidate_services = running.get("candidate_services") if isinstance(running.get("candidate_services"), list) and running.get("candidate_services") else _candidate_services(raw_processes, raw_ports)

    return {
        "ok": True,
        "mode": "fallback_from_live_profile",
        "data": {
            "agent": payload.get("agent", {}),
            "memory": {
                "total": hw.get("ram_total"),
                "free": hw.get("ram_free"),
                "usage": hw.get("ram_usage"),
            },
            "processes": top_processes,
            "services": candidate_services,
            "ports": listening_ports,
            "files": [],
        },
    }


@router.get("/agents/{agent_name}/runtime-snapshot")
def runtime_snapshot(agent_name: str, ctx: ServiceContext = Depends(get_ctx)):
    mode = _mode()
    if mode == "local_script":
        result = _run_script(agent_name)
        if result.get("ok"):
            return result
    return _fallback(ctx, agent_name)
