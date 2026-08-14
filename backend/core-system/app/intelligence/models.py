from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class UnifiedEvent:
    id: str
    source: str
    event_timestamp: str
    ingested_at: str

    target_type: str
    target_value: str
    entity_key: str

    agent: Optional[str] = None
    hostname: Optional[str] = None
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    user: Optional[str] = None

    severity: int = 0
    security_class: str = "noise"
    family: str = "generic"

    title_ar: str = "حدث أمني"
    category_ar: str = "تنبيه أمني"
    rule: str = "Unknown"

    source_type: str = "host"
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityPattern:
    id: str
    target_type: str
    target_value: str
    entity_key: str

    family: str
    security_class: str
    title_ar: str
    category_ar: str
    rule: str

    max_severity: int
    count: int
    anomaly_score: float

    first_seen: str
    last_seen: str

    sources: List[str] = field(default_factory=list)
    events: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityCase:
    id: str
    case_type: str
    title_ar: str
    summary_ar: str

    target_type: str
    target_value: str
    entity_key: str

    status: str
    risk_score: int
    risk_level: str
    confidence: float

    opened_at: str
    updated_at: str

    pattern_ids: List[str] = field(default_factory=list)
    families: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    reasons_ar: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Recommendation:
    id: str
    case_id: str
    action: str
    target_type: str
    target_value: Optional[str]

    risk: str
    confidence: float
    source: str

    title_ar: str
    rationale_ar: str
    mode: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)