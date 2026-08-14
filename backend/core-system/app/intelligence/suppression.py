from __future__ import annotations

import ipaddress
from typing import Optional, Tuple


def _safe_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except Exception:
        return None


def is_private_or_local_ip(value: Optional[str]) -> bool:
    if not value:
        return False
    ip = _safe_ip(value)
    if not ip:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
    )


def choose_network_primary_target(src_ip: Optional[str], dest_ip: Optional[str]) -> Tuple[str, str]:
    src_local = is_private_or_local_ip(src_ip)
    dest_local = is_private_or_local_ip(dest_ip)

    # إذا طرف واحد محلي والآخر ليس محليًا، نعتبر المحلي هو الهدف الأساسي للتحقيق
    if src_ip and src_local and not dest_local:
        return "ip", src_ip
    if dest_ip and dest_local and not src_local:
        return "ip", dest_ip

    # لو الاثنين محليان، نختار src
    if src_ip and src_local and dest_local:
        return "ip", src_ip

    # لو src link-local وdest multicast نحتفظ بالـsrc
    if src_ip:
        return "ip", src_ip
    if dest_ip:
        return "ip", dest_ip

    return "none", "unknown"


def is_lab_signature(rule_text: str) -> bool:
    text = (rule_text or "").lower()
    return text.startswith("s-xdr test:") or "s-xdr test:" in text


def is_benign_startup_rule(rule_text: str) -> bool:
    text = (rule_text or "").lower()
    return text in {
        "wazuh server started.",
        "wazuh agent started.",
        "agent event queue is back to normal load.",
    }


def is_low_value_operational(rule_text: str) -> bool:
    text = (rule_text or "").lower()
    return text in {
        "pam: login session opened.",
    }


def is_container_overlay_rootcheck(file_path: Optional[str]) -> bool:
    if not file_path:
        return False
    text = file_path.lower()
    return (
        "/var/lib/docker/overlay2/" in text
        or "/merged/var/ossec/framework/python/" in text
        or "/diff/var/ossec/framework/python/" in text
    )