from __future__ import annotations

from typing import Any, Dict, List

from .case_engine import build_cases
from .classifier import classify_events
from .decision_policy import apply_decision_policy
from .pattern_engine import build_patterns
from .recommendation_engine import build_recommendations
from .store import IntelligenceStore


class SxdrIntelligenceEngine:
    def __init__(self, store):
        self.store = store
        self.intel_store = IntelligenceStore(store)

    def process_recent_window(self, raw_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        unified = classify_events(raw_events)
        patterns = build_patterns(unified)

        watch_agents = self.intel_store.watchlist_agents()
        watch_ips = self.intel_store.watchlist_ips()

        cases = build_cases(patterns, watch_agents=watch_agents, watch_ips=watch_ips)
        recommendations = build_recommendations(cases)
        recommendations = apply_decision_policy(recommendations)

        pattern_dicts = [p.to_dict() for p in patterns]
        case_dicts = [c.to_dict() for c in cases]
        rec_dicts = [r.to_dict() for r in recommendations]

        self.intel_store.save_patterns(pattern_dicts)
        self.intel_store.save_cases(case_dicts)
        self.intel_store.save_recommendations(rec_dicts)

        return {
            "events": [e.to_dict() for e in unified],
            "patterns": pattern_dicts,
            "cases": case_dicts,
            "recommendations": rec_dicts,
        }