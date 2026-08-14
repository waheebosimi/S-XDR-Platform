"""Basic correlation engine (improved v2).

Goals:
- Avoid correlating every low-value network record.
- Prefer strong and explainable signals.
- Open incidents only for:
  * cross-source correlation (host + network)
  * repeated strong signals
  * higher combined severity
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Tuple


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _get_rule_id(ev: Dict[str, Any]) -> str | None:
    raw = ev.get("raw")
    if isinstance(raw, dict):
        rule = raw.get("rule")
        if isinstance(rule, dict):
            rid = _clean(rule.get("id"))
            if rid:
                return rid
    return None


def _get_agent_name(ev: Dict[str, Any]) -> str | None:
    agent = _clean(ev.get("agent"))
    if agent:
        return agent

    raw = ev.get("raw")
    if isinstance(raw, dict):
        ag = raw.get("agent")
        if isinstance(ag, dict):
            name = _clean(ag.get("name"))
            if name:
                return name

    return None


def _get_host_name(ev: Dict[str, Any]) -> str | None:
    host = _clean(ev.get("host")) or _clean(ev.get("hostname"))
    if host:
        return host

    raw = ev.get("raw")
    if isinstance(raw, dict):
        pre = raw.get("predecoder")
        if isinstance(pre, dict):
            hostname = _clean(pre.get("hostname"))
            if hostname:
                return hostname

    return None


def _event_source(ev: Dict[str, Any]) -> str:
    src = _clean(ev.get("source"))
    if src:
        return src

    if _clean(ev.get("type")) == "network":
        return "suricata"

    return "wazuh"


def _severity(ev: Dict[str, Any]) -> int:
    try:
        return int(ev.get("severity", 0) or 0)
    except Exception:
        return 0


def _is_correlatable(ev: Dict[str, Any]) -> bool:
    if "correlatable" in ev:
        return bool(ev.get("correlatable"))

    src = _event_source(ev)
    sev = _severity(ev)

    # Wazuh host events نعتبرها ذات معنى أكثر
    if src == "wazuh":
        return sev >= 3

    # network without explicit correlatable signal تحتاج شدة أعلى
    return sev >= 5


def _is_strong_signal(ev: Dict[str, Any]) -> bool:
    sev = _severity(ev)
    src = _event_source(ev)
    event_type = _clean(ev.get("event_type")) or "unknown"

    if src == "wazuh" and sev >= 5:
        return True

    if src == "suricata" and event_type == "alert" and sev >= 4:
        return True

    return sev >= 7


def _correlation_key(ev: Dict[str, Any]) -> str:
    src_ip = _clean(ev.get("src_ip")) or _clean(ev.get("source_ip"))
    if src_ip:
        return src_ip

    agent = _get_agent_name(ev)
    if agent:
        return f"agent:{agent}"

    host = _get_host_name(ev)
    if host:
        return f"host:{host}"

    rule_id = _get_rule_id(ev)
    if rule_id:
        return f"rule:{rule_id}"

    event_type = _clean(ev.get("event_type")) or "unknown"
    alert = _clean(ev.get("alert")) or "unknown"
    return f"unattributed:{event_type}:{alert}"


class Correlator:
    def __init__(self, window_seconds: int = 300, min_events: int = 3, min_severity_sum: int = 10):
        self.window_seconds = window_seconds
        self.min_events = min_events
        self.min_severity_sum = min_severity_sum
        self.buffers: Dict[str, Deque[Tuple[float, Dict[str, Any]]]] = defaultdict(lambda: deque(maxlen=300))

    def add_events(self, normalized_events: List[Dict[str, Any]]) -> None:
        now = time.time()
        cutoff = now - self.window_seconds

        for ev in normalized_events:
            key = _correlation_key(ev)
            dq = self.buffers[key]
            dq.append((now, ev))

            while dq and dq[0][0] < cutoff:
                dq.popleft()

    def get_active(self) -> List[Dict[str, Any]]:
        now = time.time()
        cutoff = now - self.window_seconds
        out: List[Dict[str, Any]] = []

        for key, dq in list(self.buffers.items()):
            while dq and dq[0][0] < cutoff:
                dq.popleft()

            if not dq:
                continue

            all_events = [e for _, e in dq]
            eligible = [e for e in all_events if _is_correlatable(e)]

            if len(eligible) < self.min_events:
                continue

            sev_sum = sum(_severity(e) for e in eligible)
            strong_count = sum(1 for e in eligible if _is_strong_signal(e))
            distinct_sources = len({_event_source(e) for e in eligible})
            has_cross_source = distinct_sources >= 2

            # لا نفتح correlation لمجرد telemetry أو batch ضعيفة
            if not has_cross_source and strong_count < 2:
                continue

            if sev_sum < self.min_severity_sum and strong_count < 3:
                continue

            out.append(
                {
                    "source_ip": key,
                    "event_count": len(eligible),
                    "severity_sum": sev_sum,
                    "strong_event_count": strong_count,
                    "distinct_sources": distinct_sources,
                    "correlation_type": "cross_source" if has_cross_source else "strong_single_source",
                    "events": all_events[-50:],
                    "correlated_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)),
                }
            )

        out.sort(
            key=lambda x: (
                x.get("distinct_sources", 0),
                x.get("strong_event_count", 0),
                x.get("severity_sum", 0),
            ),
            reverse=True,
        )
        return out

    def should_create_incident(self, corr: Dict[str, Any]) -> bool:
        distinct_sources = int(corr.get("distinct_sources", 0) or 0)
        strong_count = int(corr.get("strong_event_count", 0) or 0)
        sev_sum = int(corr.get("severity_sum", 0) or 0)
        event_count = int(corr.get("event_count", 0) or 0)

        if distinct_sources >= 2 and (strong_count >= 1 or sev_sum >= 12):
            return True

        if strong_count >= 3:
            return True

        if sev_sum >= 25 and event_count >= 4:
            return True

        return False