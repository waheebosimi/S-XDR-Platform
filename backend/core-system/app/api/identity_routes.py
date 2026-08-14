from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field

from app.api.auth_deps import actor_from_user, require_permission
from app.identity.overrides import delete_asset, list_assets, upsert_asset
from app.identity.resolver import build_asset_index, candidate_asset_for_ip, identity_review, safe_str
from app.services import ServiceContext

router = APIRouter(tags=["identity"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


class IdentityUpsert(BaseModel):
    agent: str = Field(..., min_length=1)
    ips: List[str] = Field(default_factory=list)
    hostnames: List[str] = Field(default_factory=list)
    notes: str = ""
    actor: str = "analyst"


class ResolveRequest(BaseModel):
    ip: Optional[str] = None
    hostname: Optional[str] = None
    agent: Optional[str] = None


class IdentityIpPatch(BaseModel):
    ip: str = Field(..., min_length=1)
    actor: str = "analyst"
    notes: str = ""


@router.get("/identity/assets")
def get_identity_assets(ctx: ServiceContext = Depends(get_ctx)) -> Dict[str, Any]:
    items = list_assets()
    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    ip_mappings = sum(len(x.get("ips") or []) for x in items)
    host_mappings = sum(len(x.get("hostnames") or []) for x in items)
    return {
        "items": items,
        "profiles": list((asset_index.get("asset_profiles") or {}).values()),
        "total": len(items),
        "ip_mappings": ip_mappings,
        "hostname_mappings": host_mappings,
    }


@router.post("/identity/assets")
def post_identity_asset(payload: IdentityUpsert, user=Depends(require_permission("manage_cases", "manage_settings"))) -> Dict[str, Any]:
    try:
        item = upsert_asset(
            agent=payload.agent,
            ips=payload.ips,
            hostnames=payload.hostnames,
            notes=payload.notes,
            actor=actor_from_user(user),
        )
        return {"ok": True, "item": item}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/identity/assets/{agent}/ips")
def add_identity_ip(agent: str, payload: IdentityIpPatch, user=Depends(require_permission("manage_cases", "manage_settings"))) -> Dict[str, Any]:
    item = upsert_asset(
        agent=agent,
        ips=[payload.ip],
        hostnames=[agent],
        notes=payload.notes or "ربط IP من مركز مراجعة الهوية.",
        actor=actor_from_user(user),
    )
    return {"ok": True, "item": item}


@router.delete("/identity/assets/{agent}")
def delete_identity_asset(agent: str, _user=Depends(require_permission("manage_cases", "manage_settings"))) -> Dict[str, Any]:
    return {"ok": delete_asset(agent), "agent": agent}


@router.post("/identity/resolve")
def resolve_identity(payload: ResolveRequest, ctx: ServiceContext = Depends(get_ctx)) -> Dict[str, Any]:
    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    assets = list_assets()
    ip = (payload.ip or "").strip()
    hostname = (payload.hostname or "").strip().lower()
    agent = (payload.agent or "").strip()

    ip_to_agent = asset_index.get("ip_to_agent") or {}
    hostname_to_agent = asset_index.get("hostname_to_agent") or {}
    profiles = asset_index.get("asset_profiles") or {}

    if ip and ip in ip_to_agent:
        matched_agent = ip_to_agent[ip]
        return {"matched": True, "agent": matched_agent, "source": "ip", "profile": profiles.get(matched_agent)}
    if hostname and hostname in hostname_to_agent:
        matched_agent = hostname_to_agent[hostname]
        return {"matched": True, "agent": matched_agent, "source": "hostname", "profile": profiles.get(matched_agent)}
    if agent and agent in profiles:
        return {"matched": True, "agent": agent, "source": "agent", "profile": profiles.get(agent)}

    for item in assets:
        if agent and item.get("agent") == agent:
            return {"matched": True, "agent": item.get("agent"), "source": "manual_agent", "item": item}
        if ip and ip in (item.get("ips") or []):
            return {"matched": True, "agent": item.get("agent"), "source": "manual_ip", "item": item}
        if hostname and hostname in [str(x).lower() for x in (item.get("hostnames") or [])]:
            return {"matched": True, "agent": item.get("agent"), "source": "manual_hostname", "item": item}

    return {"matched": False, "agent": None, "source": None, "candidate": candidate_asset_for_ip(ip, asset_index) if ip else None}


@router.get("/identity/review")
def get_identity_review(ctx: ServiceContext = Depends(get_ctx)) -> Dict[str, Any]:
    wazuh_events = ctx.store.get_latest("wazuh")
    suricata_events = ctx.store.get_latest("suricata")
    asset_index = build_asset_index(wazuh_events, suricata_events)
    all_events = wazuh_events + suricata_events
    review = identity_review(all_events, asset_index, limit=100)
    return {
        **review,
        "profiles": list((asset_index.get("asset_profiles") or {}).values()),
        "known_agents": len(asset_index.get("agent_to_ips") or {}),
        "known_ip_mappings": len(asset_index.get("ip_to_agent") or {}),
    }
