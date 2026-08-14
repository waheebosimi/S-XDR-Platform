from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Tuple

from .models import SecurityPattern, UnifiedEvent


def _parse_iso(ts: str) -> datetime:
    text = ts
    if text.endswith("Z"):
        text = text.replace("Z", "+00:00")
    if len(text) > 5 and (text[-5] in {"+", "-"}) and text[-3] != ":":
        text = f"{text[:-2]}:{text[-2:]}"
    try:
        return datetime.fromisoformat(text)
    except Exception:
        return datetime.now(timezone.utc)


def build_patterns(events: List[UnifiedEvent]) -> List[SecurityPattern]:
    grouped: Dict[Tuple[str, str, str, str], List[UnifiedEvent]] = defaultdict(list)

    for ev in events:
        if ev.security_class == "noise":
            continue
        key = (ev.entity_key, ev.family, ev.title_ar, ev.rule)
        grouped[key].append(ev)

    patterns: List[SecurityPattern] = []

    for (entity_key, family, title_ar, rule), bucket in grouped.items():
        bucket.sort(key=lambda e: e.event_timestamp)
        first_seen = bucket[0].event_timestamp
        last_seen = bucket[-1].event_timestamp
        max_sev = max(e.severity for e in bucket)
        target_type = bucket[-1].target_type
        target_value = bucket[-1].target_value
        security_class = bucket[-1].security_class
        category_ar = bucket[-1].category_ar

        sources = sorted({e.source for e in bucket})

        # baseline-lite anomaly score
        # بسيط وسريع: يعتمد على التكرار + الشدة + تنوع المصادر
        anomaly_score = min(
            1.0,
            (len(bucket) * 0.06) + (max_sev * 0.04) + (len(sources) * 0.12),
        )

        seed = f"{entity_key}|{family}|{title_ar}|{rule}"
        pid = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:20]

        patterns.append(
            SecurityPattern(
                id=pid,
                target_type=target_type,
                target_value=target_value,
                entity_key=entity_key,
                family=family,
                security_class=security_class,
                title_ar=title_ar,
                category_ar=category_ar,
                rule=rule,
                max_severity=max_sev,
                count=len(bucket),
                anomaly_score=round(anomaly_score, 3),
                first_seen=first_seen,
                last_seen=last_seen,
                sources=sources,
                events=[e.to_dict() for e in bucket[-20:]],
            )
        )

    patterns.sort(
        key=lambda p: (p.max_severity, p.count, p.last_seen),
        reverse=True,
    )
    return patterns