from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Set

from app.response.guards import is_in_protected_cidrs, is_protected_agent, is_public_ipv4
from app.response.models import Recommendation


def _stable_id(*parts: str) -> str:
    raw = "|".join(parts)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def _groups_from_event(ev: Dict[str, Any]) -> Set[str]:
    raw = ev.get("raw") or {}
    rule = raw.get("rule") if isinstance(raw, dict) else None
    groups = rule.get("groups") if isinstance(rule, dict) else None
    if isinstance(groups, list):
        return {str(x).strip().lower() for x in groups if str(x).strip()}
    return set()


def _mitre_ids_from_event(ev: Dict[str, Any]) -> Set[str]:
    raw = ev.get("raw") or {}
    rule = raw.get("rule") if isinstance(raw, dict) else None
    mitre = rule.get("mitre") if isinstance(rule, dict) else None
    ids = mitre.get("id") if isinstance(mitre, dict) else None
    if isinstance(ids, list):
        return {str(x).strip().upper() for x in ids if str(x).strip()}
    return set()


def _recommend_for_wazuh_event(ev: Dict[str, Any]) -> List[Recommendation]:
    out: List[Recommendation] = []

    severity = int(ev.get("severity") or 0)
    rule = str(ev.get("rule") or "")
    agent = ev.get("agent")
    src_ip = ev.get("src_ip")
    groups = _groups_from_event(ev)
    mitre_ids = _mitre_ids_from_event(ev)

    if src_ip and is_public_ipv4(src_ip) and not is_in_protected_cidrs(src_ip) and severity >= 7:
        out.append(
            Recommendation(
                id=_stable_id("block_ip", src_ip, rule),
                action="block_ip",
                target_type="ip",
                target_value=src_ip,
                source="wazuh",
                risk="high",
                reason=f"Public source IP with high-severity Wazuh signal: {rule}",
                executable=True,
                event_type=ev.get("type"),
                rule=rule,
                severity=severity,
                agent=agent,
                src_ip=src_ip,
            )
        )

    if ("promisc" in groups or "T1040" in mitre_ids or "sniffing" in rule.lower()) and agent:
        out.append(
            Recommendation(
                id=_stable_id("investigate_agent", str(agent), rule),
                action="investigate_agent",
                target_type="agent",
                target_value=str(agent),
                source="wazuh",
                risk="high" if severity >= 7 else "medium",
                reason="Wazuh detected endpoint behavior related to sniffing/promiscuous mode",
                executable=False if is_protected_agent(str(agent)) else True,
                event_type=ev.get("type"),
                rule=rule,
                severity=severity,
                agent=agent,
                src_ip=src_ip,
            )
        )

    if severity >= 6:
        target_type = "ip" if src_ip else "agent"
        target_value = src_ip or agent
        if target_value:
            out.append(
                Recommendation(
                    id=_stable_id("add_watchlist", str(target_value), rule),
                    action="add_watchlist",
                    target_type=target_type,
                    target_value=str(target_value),
                    source="wazuh",
                    risk="medium",
                    reason="Repeated or high-severity signal worth monitoring",
                    executable=True,
                    event_type=ev.get("type"),
                    rule=rule,
                    severity=severity,
                    agent=agent,
                    src_ip=src_ip,
                )
            )

    if not out:
        out.append(
            Recommendation(
                id=_stable_id("no_action", rule or "unknown"),
                action="no_action",
                target_type="none",
                target_value=None,
                source="wazuh",
                risk="low",
                reason="No response action recommended for this event",
                executable=False,
                event_type=ev.get("type"),
                rule=rule,
                severity=severity,
                agent=agent,
                src_ip=src_ip,
            )
        )

    return out


def build_recommendations_from_events(events: Iterable[Dict[str, Any]]) -> List[Recommendation]:
    out: List[Recommendation] = []
    seen: Set[str] = set()

    for ev in events or []:
        ev_type = (ev.get("type") or "").lower()
        if ev_type == "endpoint":
            recs = _recommend_for_wazuh_event(ev)
        else:
            recs = []

        for rec in recs:
            if rec.id in seen:
                continue
            seen.add(rec.id)
            out.append(rec)

    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda x: (rank.get(x.risk, 3), x.action, x.target_value or ""))
    return out
