from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional


DecisionType = Literal["open", "update", "close", "noop"]


@dataclass
class IncidentEvidence:
    """Compact evidence record (store raw event snippets)."""
    ts: str
    source: str
    summary: str
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IncidentRecord:
    id: str
    key: str
    title: str
    severity: int
    status: str = "open"
    source_ip: Optional[str] = None

    created_at: str = ""
    created_at_epoch: int = 0

    updated_at: str = ""
    updated_at_epoch: int = 0

    # Counters
    event_count: int = 0
    severity_sum: int = 0

    # Evidence (bounded)
    evidence: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class Decision:
    kind: DecisionType
    incident: Optional[Dict[str, Any]] = None
    reason: str = ""
