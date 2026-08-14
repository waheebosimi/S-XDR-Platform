from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.detection.dictionary import detection_view, translate_title
from app.identity.overrides import apply_overrides, list_assets


def safe_str(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def safe_int(value: Any, fallback: int = 0) -> int:
    try:
        if value is None or value == "":
            return fallback
        return int(float(value))
    except Exception:
        return fallback


def raw_dict(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("raw")
    return raw if isinstance(raw, dict) else {}


def lower_blob(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str).lower()
    except Exception:
        return str(value).lower()


def parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def pick_time(event: Dict[str, Any]) -> str:
    for key in ("event_timestamp", "timestamp", "last_seen", "last_seen_iso", "first_seen_iso", "created_at", "updated_at", "opened_at", "ingested_at"):
        value = event.get(key)
        if value:
            return str(value)
    return ""


def event_time_dt(event: Dict[str, Any]) -> Optional[datetime]:
    return parse_dt(pick_time(event))


def source(event: Dict[str, Any]) -> str:
    src = safe_str(event.get("source"), "").lower()
    if src in {"wazuh", "suricata"}:
        return src
    event_type_value = safe_str(event.get("event_type") or raw_dict(event).get("event_type"), "").lower()
    if event_type_value in {"alert", "dns", "http", "tls", "flow", "stats", "fileinfo", "netflow"}:
        return "suricata"
    return "wazuh"


def event_type(event: Dict[str, Any]) -> str:
    return safe_str(event.get("event_type") or raw_dict(event).get("event_type"), "event").lower()


def nested_get(obj: Dict[str, Any], path: Iterable[str]) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def src_ip(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    for value in (
        event.get("src_ip"), event.get("srcip"), event.get("source_ip"),
        raw.get("src_ip"), raw.get("srcip"), raw.get("source_ip"),
        nested_get(raw, ("flow", "src_ip")), nested_get(raw, ("data", "srcip")),
    ):
        text = safe_str(value, "")
        if text:
            return text
    return ""


def dst_ip(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    for value in (
        event.get("dest_ip"), event.get("dst_ip"), event.get("dstip"), event.get("destination_ip"),
        raw.get("dest_ip"), raw.get("dst_ip"), raw.get("dstip"), raw.get("destination_ip"),
        nested_get(raw, ("flow", "dest_ip")), nested_get(raw, ("data", "dstip")),
    ):
        text = safe_str(value, "")
        if text:
            return text
    return ""


def agent_id(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    raw_agent = raw.get("agent")
    if isinstance(raw_agent, dict):
        text = safe_str(raw_agent.get("id"), "")
        if text:
            return text
    return safe_str(event.get("agent_id"), "")


def agent_name(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    raw_agent = raw.get("agent")
    if isinstance(raw_agent, dict):
        name = safe_str(raw_agent.get("name") or raw_agent.get("id"), "")
        if name:
            return name
    for value in (event.get("agent"), event.get("target_value"), event.get("host"), event.get("hostname"), raw.get("hostname")):
        text = safe_str(value, "")
        if text:
            return text
    return ""


def agent_ips(event: Dict[str, Any]) -> List[str]:
    raw = raw_dict(event)
    raw_agent = raw.get("agent")
    candidates: List[Any] = []
    if isinstance(raw_agent, dict):
        candidates.extend([raw_agent.get("ip"), raw_agent.get("ip_address")])
    candidates.extend([
        event.get("agent_ip"), event.get("ip"), event.get("src_ip"), event.get("host_ip"),
        raw.get("agent_ip"), raw.get("ip"), raw.get("host_ip"),
    ])
    out: List[str] = []
    for value in candidates:
        text = safe_str(value, "")
        if text and text not in out:
            out.append(text)
    return out


def title(event: Dict[str, Any]) -> str:
    return translate_title(event, source(event), event_type(event))


def raw_title(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    alert = raw.get("alert")
    alert_sig = alert.get("signature") if isinstance(alert, dict) else ""
    for value in (
        event.get("title_ar"), event.get("title"), event.get("rule"), event.get("alert"),
        alert_sig, event.get("event_type"), raw.get("event_type"),
    ):
        text = safe_str(value, "")
        if text:
            return text
    return "حدث أمني"


def description(event: Dict[str, Any]) -> str:
    view = detection_view(event, source(event), event_type(event))
    if view.get("explanation_ar"):
        return str(view.get("explanation_ar"))
    raw = raw_dict(event)
    alert = raw.get("alert")
    for value in (
        event.get("description"), event.get("summary_ar"), event.get("category_ar"), event.get("rule"),
        alert.get("signature") if isinstance(alert, dict) else None,
    ):
        text = safe_str(value, "")
        if text:
            return text
    return ""


def raw_suricata_signature_severity(event: Dict[str, Any]) -> int:
    raw = raw_dict(event)
    alert = raw.get("alert")
    if isinstance(alert, dict):
        return safe_int(alert.get("severity"), 0)
    return safe_int(event.get("signature_severity"), 0)


def normalized_severity(event: Dict[str, Any]) -> int:
    src = source(event)
    sev = safe_int(event.get("severity"), 0)
    if src == "suricata":
        et = event_type(event)
        if et != "alert":
            return min(max(sev, 0), 2)
        sig_sev = raw_suricata_signature_severity(event)
        if sig_sev == 1:
            return 9
        if sig_sev == 2:
            return 7
        if sig_sev == 3:
            return 5
        return max(min(sev, 10), 4)
    return max(0, min(sev, 10))


def hostname_value(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    raw_agent = raw.get("agent")
    if isinstance(raw_agent, dict):
        name = safe_str(raw_agent.get("name"), "")
        if name:
            return name
    for value in (event.get("hostname"), event.get("host"), raw.get("hostname"), nested_get(raw, ("host", "hostname"))):
        text = safe_str(value, "")
        if text:
            return text
    return ""


def ip_kind(ip: str) -> str:
    text = safe_str(ip, "")
    if not text:
        return "empty"
    try:
        obj = ipaddress.ip_address(text)
    except Exception:
        return "invalid"
    if obj.is_loopback:
        return "loopback"
    if obj.is_multicast:
        return "multicast"
    if obj.is_unspecified:
        return "unspecified"
    if obj.is_link_local:
        return "link_local"
    if obj.is_private:
        return "internal"
    return "external"


def is_noise_ip(ip: str) -> bool:
    return ip_kind(ip) in {"loopback", "multicast", "unspecified", "link_local", "invalid", "empty"}


def fingerprint_for(agent: str, agent_id_value: str = "", hostnames: Optional[List[str]] = None) -> str:
    host_blob = ",".join(sorted([x for x in (hostnames or []) if x]))
    base = "|".join([safe_str(agent).lower(), safe_str(agent_id_value).lower(), host_blob.lower()])
    if not base.strip("|"):
        base = "unknown"
    return hashlib.sha1(base.encode("utf-8", errors="ignore")).hexdigest()[:16]


def build_asset_index(wazuh_events: List[Dict[str, Any]], suricata_events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    ip_to_agent: Dict[str, str] = {}
    agent_to_ips: Dict[str, set[str]] = defaultdict(set)
    agent_last_seen: Dict[str, str] = {}
    hostname_to_agent: Dict[str, str] = {}
    agent_ids: Dict[str, str] = {}
    agent_sources: Dict[str, set[str]] = defaultdict(set)
    ip_history: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"count": 0, "first_seen": None, "last_seen": None, "sources": set(), "ip_kind": ""})

    def learn_ip(agent: str, ip: str, src: str, ts: str) -> None:
        clean_agent = safe_str(agent, "")
        clean_ip = safe_str(ip, "")
        if not clean_agent or not clean_ip:
            return
        ip_to_agent[clean_ip] = clean_agent
        agent_to_ips[clean_agent].add(clean_ip)
        row = ip_history[f"{clean_agent}|{clean_ip}"]
        row["agent"] = clean_agent
        row["ip"] = clean_ip
        row["ip_kind"] = ip_kind(clean_ip)
        row["count"] += 1
        row["sources"].add(src)
        if ts:
            if not row["first_seen"] or ts < str(row["first_seen"]):
                row["first_seen"] = ts
            if not row["last_seen"] or ts > str(row["last_seen"]):
                row["last_seen"] = ts

    for event in wazuh_events:
        agent = agent_name(event)
        if not agent:
            continue
        agent_sources[agent].add("wazuh")
        aid = agent_id(event)
        if aid:
            agent_ids[agent] = aid
        host = hostname_value(event)
        if host:
            hostname_to_agent[host.lower()] = agent
        ts = pick_time(event)
        if ts and (agent not in agent_last_seen or ts > agent_last_seen[agent]):
            agent_last_seen[agent] = ts
        for ip in agent_ips(event):
            learn_ip(agent, ip, "wazuh", ts)

    for event in suricata_events or []:
        agent = agent_name(event)
        ts = pick_time(event)
        if not agent:
            continue
        agent_sources[agent].add("suricata")
        for ip in [src_ip(event), dst_ip(event)]:
            if ip:
                learn_ip(agent, ip, "suricata", ts)

    index = apply_overrides({
        "ip_to_agent": ip_to_agent,
        "agent_to_ips": {k: sorted(v) for k, v in agent_to_ips.items()},
        "agent_last_seen": agent_last_seen,
        "hostname_to_agent": hostname_to_agent,
        "agent_ids": agent_ids,
    })

    # Rebuild IP history rows for manual overrides so reports can show them too.
    for item in index.get("manual_overrides") or []:
        agent = safe_str(item.get("agent"), "")
        for ip in item.get("ips") or []:
            clean_ip = safe_str(ip, "")
            if not agent or not clean_ip:
                continue
            row = ip_history[f"{agent}|{clean_ip}"]
            row["agent"] = agent
            row["ip"] = clean_ip
            row["ip_kind"] = ip_kind(clean_ip)
            row["source_override"] = True
            row["sources"].add("manual")

    index["ip_history"] = [
        {**{k: v for k, v in row.items() if k != "sources"}, "sources": sorted(row.get("sources") or [])}
        for row in ip_history.values()
    ]

    profiles: Dict[str, Dict[str, Any]] = {}
    all_agents = set(index.get("agent_to_ips") or {}) | set(agent_last_seen) | set(agent_ids)
    for item in index.get("manual_overrides") or []:
        if safe_str(item.get("agent")):
            all_agents.add(safe_str(item.get("agent")))
    for agent in sorted(all_agents):
        ips = sorted(set((index.get("agent_to_ips") or {}).get(agent) or []))
        hosts = [h for h, a in (index.get("hostname_to_agent") or {}).items() if a == agent]
        manual = next((x for x in (index.get("manual_overrides") or []) if safe_str(x.get("agent")) == agent), None)
        source_set = set(agent_sources.get(agent) or [])
        if manual:
            source_set.add("manual")
        confidence = 45
        if agent_ids.get(agent):
            confidence += 25
        if any(ip_kind(ip) == "internal" for ip in ips):
            confidence += 15
        if manual:
            confidence += 15
        if len(source_set) >= 2:
            confidence += 10
        confidence = min(confidence, 100)
        profiles[agent] = {
            "agent": agent,
            "agent_id": agent_ids.get(agent),
            "fingerprint": fingerprint_for(agent, agent_ids.get(agent, ""), hosts),
            "hostnames": sorted(set(hosts + ([agent] if agent else []))),
            "known_ips": ips,
            "ip_history": [x for x in index.get("ip_history") or [] if x.get("agent") == agent],
            "last_seen": agent_last_seen.get(agent) or (manual or {}).get("updated_at"),
            "sources": sorted(source_set),
            "confidence": confidence,
            "needs_review": confidence < 70 or not any(ip_kind(ip) == "internal" for ip in ips),
            "manual_override": bool(manual),
        }
    index["asset_profiles"] = profiles
    return index


def resolve_target(event: Dict[str, Any], asset_index: Dict[str, Any]) -> str:
    src = source(event)
    agent = agent_name(event)
    if src == "wazuh" and agent:
        return agent
    ip_to_agent = asset_index.get("ip_to_agent") or {}
    for ip in (src_ip(event), dst_ip(event)):
        if ip and ip in ip_to_agent:
            return str(ip_to_agent[ip])
    hostname_to_agent = asset_index.get("hostname_to_agent") or {}
    host = hostname_value(event).lower()
    if host and host in hostname_to_agent:
        return str(hostname_to_agent[host])
    if agent:
        return agent
    # Avoid promoting obvious multicast/unspecified/link-local addresses to real assets unless no other choice.
    for ip in (dst_ip(event), src_ip(event)):
        if ip and not is_noise_ip(ip):
            return ip
    if src_ip(event):
        return src_ip(event)
    if dst_ip(event):
        return dst_ip(event)
    return "unknown-target"


def candidate_asset_for_ip(ip: str, asset_index: Dict[str, Any], events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    clean_ip = safe_str(ip, "")
    if not clean_ip:
        return {"ip": clean_ip, "classification": "empty", "candidate": None, "confidence": 0, "reason_ar": "لا يوجد IP."}
    if clean_ip in (asset_index.get("ip_to_agent") or {}):
        agent = (asset_index.get("ip_to_agent") or {}).get(clean_ip)
        return {"ip": clean_ip, "classification": "known_asset", "candidate": agent, "confidence": 100, "reason_ar": "العنوان مربوط مسبقًا بأصل معروف."}
    kind = ip_kind(clean_ip)
    if kind in {"external", "multicast", "loopback", "unspecified", "link_local", "invalid"}:
        return {"ip": clean_ip, "classification": kind, "candidate": None, "confidence": 0, "reason_ar": "العنوان لا يبدو أصلًا داخليًا يحتاج ربطًا مباشرًا."}
    # Heuristic: internal IP seen near a known agent with same private subnet is candidate but needs analyst review.
    profiles = asset_index.get("asset_profiles") or {}
    best_agent = None
    best_score = 0
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except Exception:
        ip_obj = None
    for agent, profile in profiles.items():
        for known_ip in profile.get("known_ips") or []:
            try:
                known_obj = ipaddress.ip_address(known_ip)
            except Exception:
                continue
            score = 0
            if ip_obj and known_obj.version == ip_obj.version and ip_obj.is_private and known_obj.is_private:
                # Same /24 for IPv4 is a useful review hint, not an automatic link.
                if ip_obj.version == 4 and str(ip_obj).split(".")[:3] == str(known_obj).split(".")[:3]:
                    score += 55
                else:
                    score += 25
            if score > best_score:
                best_agent = agent
                best_score = score
    if best_agent:
        return {"ip": clean_ip, "classification": "candidate_internal", "candidate": best_agent, "confidence": best_score, "reason_ar": "عنوان داخلي غير مربوط ويشبه نطاق أصل معروف؛ يحتاج تأكيد محلل قبل الربط."}
    return {"ip": clean_ip, "classification": "unmapped_internal", "candidate": None, "confidence": 20, "reason_ar": "عنوان داخلي غير مربوط بأي أصل معروف."}


def identity_review(events: List[Dict[str, Any]], asset_index: Dict[str, Any], limit: int = 50) -> Dict[str, Any]:
    counts: Counter[str] = Counter()
    examples: Dict[str, Dict[str, Any]] = {}
    for event in events:
        for ip in (src_ip(event), dst_ip(event)):
            if not ip or ip in (asset_index.get("ip_to_agent") or {}):
                continue
            if ip_kind(ip) in {"loopback", "multicast", "unspecified", "link_local", "invalid", "empty"}:
                continue
            counts[ip] += 1
            examples.setdefault(ip, event)
    items = []
    for ip, count in counts.most_common(limit):
        candidate = candidate_asset_for_ip(ip, asset_index)
        items.append({
            **candidate,
            "events": count,
            "sample_title": title(examples.get(ip, {})),
            "sample_source": source(examples.get(ip, {})),
            "sample_time": pick_time(examples.get(ip, {})),
            "action_hint_ar": "اربطه بالأصل المرشح" if candidate.get("candidate") else "راجعه كأصل مستقل أو تجاهله إذا كان ضجيجًا",
        })
    return {
        "items": items,
        "total": len(items),
        "needs_review": len([x for x in items if x.get("classification") in {"candidate_internal", "unmapped_internal"}]),
    }


def event_fingerprint(event: Dict[str, Any], asset_index: Optional[Dict[str, Any]] = None, minute_bucket: bool = True) -> str:
    idx = asset_index or {}
    target = resolve_target(event, idx)
    dt = event_time_dt(event)
    bucket = ""
    if dt and minute_bucket:
        bucket = dt.replace(second=0, microsecond=0).isoformat()
    return "::".join([
        source(event),
        event_type(event),
        target,
        title(event),
        str(normalized_severity(event)),
        bucket,
    ])


def event_result(event: Dict[str, Any], idx: int, asset_index: Dict[str, Any]) -> Dict[str, Any]:
    src = source(event)
    target = resolve_target(event, asset_index)
    s_ip = src_ip(event)
    d_ip = dst_ip(event)
    view = detection_view(event, src, event_type(event))
    return {
        "id": f"event-{src}-{idx}-{abs(hash(event_fingerprint(event, asset_index))) % 100000000}",
        "type": "alert",
        "title": view.get("display_title") or title(event),
        "subtitle": f"{target} · {src}",
        "body": view.get("explanation_ar") or description(event),
        "time": pick_time(event),
        "severity": normalized_severity(event),
        "source": src,
        "target": target,
        "entities": {
            "agent": target,
            "src_ip": s_ip,
            "dst_ip": d_ip,
            "event_type": event_type(event),
            "rule": event.get("rule") or event.get("alert") or raw_title(event),
            "is_network_alert": src == "suricata" and event_type(event) == "alert",
        },
        "detection": view,
        "raw": event,
    }
