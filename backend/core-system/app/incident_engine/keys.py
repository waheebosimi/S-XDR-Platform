from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, Optional


def _safe(v: Any) -> str:
    if v is None:
        return ""
    return str(v)


def time_bucket(epoch_seconds: int, bucket_seconds: int) -> str:
    """Return a stable bucket label to optionally separate incidents over time."""
    if bucket_seconds <= 0:
        return ""
    b = int(epoch_seconds // bucket_seconds)
    return str(b)


def incident_key(
    correlation: Dict[str, Any],
    *,
    detector: str = "correlation",
    bucket_seconds: int = 0,
) -> str:
    """
    Build a deterministic incident key for deduplication.

    We aim to keep it stable for the same underlying issue:
    - entity: source_ip (primary)
    - signature/category if available
    - detector/source
    - optional time bucket
    """
    src_ip = _safe(correlation.get("source_ip") or correlation.get("src_ip") or correlation.get("ip"))
    signature = _safe(
        correlation.get("signature")
        or correlation.get("rule_id")
        or correlation.get("rule")
        or correlation.get("event_type")
        or correlation.get("category")
        or "correlation_spike"
    )
    dst_ip = _safe(correlation.get("dest_ip") or correlation.get("dst_ip"))
    dst_port = _safe(correlation.get("dest_port") or correlation.get("dst_port") or correlation.get("port"))

    now = int(time.time())
    bucket = time_bucket(now, bucket_seconds)

    raw = "|".join([detector, src_ip, signature, dst_ip, dst_port, bucket])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()
