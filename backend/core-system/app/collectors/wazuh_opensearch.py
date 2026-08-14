"""
Wazuh collector (via OpenSearch / Wazuh Indexer).

Why OpenSearch:
- Some Wazuh versions don't expose /alerts in the Manager API (404 observed).
- Wazuh Indexer always has the data.

Implementation (v2 - reliable):
- Use stable sorting by @timestamp then _id
- Use `search_after` for pagination/cursor
- Store cursor as the exact OpenSearch "sort" list in Redis (JSON), e.g. [ts_ms, "_id"]
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx

logger = logging.getLogger("sxdr.wazuh")


def fetch_alerts(
    base_url: str,
    index_pattern: str,
    user: str,
    password: str,
    ssl_verify: bool,
    cursor_sort: Optional[List[Any]],
    size: int = 200,
) -> Tuple[List[Dict[str, Any]], Optional[List[Any]]]:
    """Return (alerts, new_cursor_sort). Cursor is OpenSearch `sort` list, e.g. [ts_ms, _id]."""

    query: Dict[str, Any] = {
        "size": size,
        "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        "query": {"match_all": {}},
        "_source": True,
    }

    # Reliable cursoring: use search_after with the exact sort values from last hit.
    if cursor_sort:
        query["search_after"] = cursor_sort

    url = f"{base_url.rstrip('/')}/{index_pattern}/_search"

    try:
        with httpx.Client(verify=ssl_verify, timeout=15.0, auth=(user, password)) as client:
            r = client.post(url, json=query)
            r.raise_for_status()
            data = r.json()
    except Exception as e:
        logger.warning("Failed fetching alerts from OpenSearch: %s", e)
        return [], cursor_sort

    hits = (data.get("hits") or {}).get("hits") or []
    alerts: List[Dict[str, Any]] = []
    new_cursor = cursor_sort

    for h in hits:
        src = h.get("_source", {}) if isinstance(h, dict) else {}
        ts = src.get("@timestamp") or src.get("timestamp") or ""
        rule = "Unknown"
        sev = 3
        agent = None
        src_ip = None

        # Common Wazuh fields (best-effort)
        rinfo = src.get("rule") or {}
        if isinstance(rinfo, dict):
            rule = rinfo.get("description") or rinfo.get("name") or rule
            sev = rinfo.get("level") or sev

        agent_info = src.get("agent") or {}
        if isinstance(agent_info, dict):
            agent = agent_info.get("name") or agent_info.get("id") or agent

        # Try to find an IP in common places
        src_ip = (src.get("data") or {}).get("srcip") if isinstance(src.get("data"), dict) else None
        src_ip = src_ip or src.get("srcip") or src.get("src_ip")

        alerts.append(
            {
                "type": "endpoint",
                "timestamp": ts,
                "rule": rule,
                "severity": int(sev) if str(sev).isdigit() else 3,
                "agent": agent,
                "src_ip": src_ip,
                "raw": src,
            }
        )

        # Cursor: store exact `sort` list from OpenSearch hit, e.g. [epoch_millis, _id]
        sort_vals = h.get("sort")
        if isinstance(sort_vals, list) and len(sort_vals) >= 2:
            new_cursor = sort_vals

    return alerts, new_cursor
