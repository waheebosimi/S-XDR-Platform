from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


ResponseMode = Literal["manual", "auto"]
ResponseStatus = Literal["pending", "executed", "rejected"]


class ResponseQueueItem(BaseModel):
    id: str
    action: str
    target_type: Literal["ip", "agent", "none"]
    target_value: Optional[str] = None
    risk: Literal["low", "medium", "high"] = "low"
    mode: ResponseMode = "manual"
    status: ResponseStatus = "pending"
    reason: str
    source: Literal["wazuh", "suricata", "sxdr"] = "sxdr"
    recommendation_id: Optional[str] = None
    incident_id: Optional[str] = None
    created_at: str


class ResponseQueueResponse(BaseModel):
    items: List[ResponseQueueItem] = Field(default_factory=list)
    total: int = 0
