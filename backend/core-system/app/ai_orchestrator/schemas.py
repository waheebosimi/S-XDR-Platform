from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class AiCaseContext:
    case: Dict[str, Any]
    recommendations: List[Dict[str, Any]]
    patterns: List[Dict[str, Any]]
    similar_cases: List[Dict[str, Any]]
    watch_agents: List[str] = field(default_factory=list)
    watch_ips: List[str] = field(default_factory=list)
    candidate_actions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AiAnalysisResult:
    case_id: str
    engine_mode: str
    analyzed_at: str

    summary_ar: str
    scenario_ar: str
    analyst_notes_ar: str

    chosen_playbook: str
    playbook_steps_ar: List[str]

    priority_delta: int
    final_priority_score: int

    next_steps_ar: List[str]
    recommended_actions: List[str]
    safe_auto_action: Optional[str] = None

    tuning_suggestions: List[str] = field(default_factory=list)
    similar_cases: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
