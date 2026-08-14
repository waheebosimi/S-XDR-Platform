from __future__ import annotations

from typing import List, Optional, Literal
from pydantic import BaseModel, Field


RecommendationAction = Literal[
    "investigate_agent",
    "block_ip",
    "unblock_ip",
    "add_watchlist",
    "no_action",
]

RiskLevel = Literal["low", "medium", "high"]


class Recommendation(BaseModel):
    id: str
    action: RecommendationAction
    target_type: Literal["ip", "agent", "none"] = "none"
    target_value: Optional[str] = None
    source: Literal["wazuh", "suricata", "sxdr"] = "sxdr"
    risk: RiskLevel = "low"
    reason: str
    executable: bool = False
    event_type: Optional[str] = None
    rule: Optional[str] = None
    severity: Optional[int] = None
    agent: Optional[str] = None
    src_ip: Optional[str] = None


class RecommendationResponse(BaseModel):
    recommendations: List[Recommendation] = Field(default_factory=list)
    total: int = 0


class ActionRecord(BaseModel):
    id: str
    kind: str
    target: Optional[str] = None
    target_type: Optional[str] = None
    reason: Optional[str] = None
    result: Literal["success", "denied", "error"] = "success"
    details: dict = Field(default_factory=dict)
    created_at: str


class ActionsResponse(BaseModel):
    actions: List[ActionRecord] = Field(default_factory=list)
    total: int = 0


class WatchlistAddRequest(BaseModel):
    ip: str
    reason: Optional[str] = "manual_watchlist"


class WatchlistAddAgentRequest(BaseModel):
    agent: str
    reason: Optional[str] = "manual_watchlist"


class WatchlistResponse(BaseModel):
    ips: List[str] = Field(default_factory=list)
    total: int = 0


class WatchlistAgentsResponse(BaseModel):
    agents: List[str] = Field(default_factory=list)
    total: int = 0


class ApplyRecommendationRequest(BaseModel):
    action: RecommendationAction
    target_type: Literal["ip", "agent", "none"]
    target_value: Optional[str] = None
    reason: Optional[str] = "manual_apply"


class ApplyRecommendationResponse(BaseModel):
    status: Literal["applied", "denied", "unsupported"]
    action: RecommendationAction
    target_type: Literal["ip", "agent", "none"]
    target_value: Optional[str] = None
    message: str

class BuildQueueFromRecommendationRequest(BaseModel):
    action: RecommendationAction
    target_type: Literal["ip", "agent", "none"]
    target_value: Optional[str] = None
    source: Literal["wazuh", "suricata", "sxdr"] = "sxdr"
    risk: RiskLevel = "medium"
    reason: str = "manual_queue_build"
    recommendation_id: Optional[str] = None