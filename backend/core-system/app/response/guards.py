from __future__ import annotations

import ipaddress
import os
from typing import Iterable, Optional, Set


DEFAULT_PROTECTED_CIDRS = {
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
}

DEFAULT_PROTECTED_AGENTS = {"my-computer", "localhost", "wping"}


def _load_cidrs_from_env() -> Set[str]:
    raw = (os.getenv("SXDR_PROTECTED_CIDRS") or "").strip()
    if not raw:
        return set()
    return {x.strip() for x in raw.split(",") if x.strip()}


def _load_agents_from_env() -> Set[str]:
    raw = (os.getenv("SXDR_PROTECTED_AGENT_NAMES") or "").strip()
    if not raw:
        return set()
    return {x.strip() for x in raw.split(",") if x.strip()}


def protected_cidrs() -> Set[str]:
    return set(DEFAULT_PROTECTED_CIDRS) | _load_cidrs_from_env()


def protected_agents() -> Set[str]:
    return set(DEFAULT_PROTECTED_AGENTS) | _load_agents_from_env()


def is_valid_ipv4(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except Exception:
        return False


def is_public_ipv4(value: Optional[str]) -> bool:
    if not is_valid_ipv4(value):
        return False
    ip = ipaddress.ip_address(value)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)


def is_in_protected_cidrs(value: Optional[str], cidrs: Optional[Iterable[str]] = None) -> bool:
    if not is_valid_ipv4(value):
        return False
    ip = ipaddress.ip_address(value)
    for cidr in cidrs or protected_cidrs():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip in net:
                return True
        except Exception:
            continue
    return False


def is_protected_agent(agent_name: Optional[str]) -> bool:
    if not agent_name:
        return False
    return agent_name in protected_agents()
