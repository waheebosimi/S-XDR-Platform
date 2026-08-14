from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    timestamp: str
    redis: str
    wazuh: str
    uptime: float


class Stats(BaseModel):
    wazuh_events_processed: int = 0
    suricata_events_processed: int = 0
    correlated_events: int = 0
    incidents_created: int = 0
    start_time: str


class StatsResponse(BaseModel):
    stats: Stats
    cached_keys: int


class SuricataEvent(BaseModel):
    timestamp: str
    event_type: str
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    proto: Optional[str] = None
    alert: Optional[str] = None
    severity: Optional[int] = None
    raw: Dict[str, Any] = Field(default_factory=dict)


class WazuhAlert(BaseModel):
    timestamp: str
    rule: str
    severity: int
    agent: Optional[str] = None
    src_ip: Optional[str] = None
    raw: Dict[str, Any] = Field(default_factory=dict)


class CorrelationItem(BaseModel):
    source_ip: str
    event_count: int
    correlated_at: str
    events: Optional[List[Dict[str, Any]]] = None


class CorrelationsResponse(BaseModel):
    correlations: List[CorrelationItem]
    total: int


class Incident(BaseModel):
    # Required/basic
    id: str
    created_at: str
    title: str
    severity: int
    source_ip: Optional[str] = None
    status: str = "open"

    # Useful production fields (optional/backward compatible)
    updated_at: Optional[str] = None
    event_count: Optional[int] = None
    severity_sum: Optional[int] = None
    key: Optional[str] = None

    # Potentially large
    evidence: List[Dict[str, Any]] = Field(default_factory=list)


class IncidentsResponse(BaseModel):
    incidents: List[Incident]
    total: int