from __future__ import annotations

from typing import Any, Dict, List

from .schemas import AiCaseContext


def build_case_context(
    case_item: Dict[str, Any],
    recommendations: List[Dict[str, Any]],
    patterns: List[Dict[str, Any]],
    similar_cases: List[Dict[str, Any]],
    watch_agents: List[str],
    watch_ips: List[str],
) -> AiCaseContext:
    candidate_actions = []
    for rec in recommendations:
        action = str(rec.get("action") or "").strip()
        if action and action not in candidate_actions:
            candidate_actions.append(action)

    minimal_patterns = []
    for pat in patterns[:8]:
        minimal_patterns.append(
            {
                "id": pat.get("id"),
                "family": pat.get("family"),
                "title_ar": pat.get("title_ar"),
                "category_ar": pat.get("category_ar"),
                "count": pat.get("count"),
                "max_severity": pat.get("max_severity"),
                "sources": pat.get("sources", []),
                "last_seen": pat.get("last_seen"),
            }
        )

    minimal_recs = []
    for rec in recommendations[:5]:
        minimal_recs.append(
            {
                "id": rec.get("id"),
                "action": rec.get("action"),
                "risk": rec.get("risk"),
                "mode": rec.get("mode"),
                "title_ar": rec.get("title_ar"),
                "rationale_ar": rec.get("rationale_ar"),
            }
        )

    return AiCaseContext(
        case={
            "id": case_item.get("id"),
            "case_type": case_item.get("case_type"),
            "title_ar": case_item.get("title_ar"),
            "summary_ar": case_item.get("summary_ar"),
            "target_type": case_item.get("target_type"),
            "target_value": case_item.get("target_value"),
            "risk_level": case_item.get("risk_level"),
            "risk_score": case_item.get("risk_score"),
            "confidence": case_item.get("confidence"),
            "sources": case_item.get("sources", []),
            "families": case_item.get("families", []),
            "reasons_ar": case_item.get("reasons_ar", []),
        },
        recommendations=minimal_recs,
        patterns=minimal_patterns,
        similar_cases=similar_cases[:3],
        watch_agents=watch_agents,
        watch_ips=watch_ips,
        candidate_actions=candidate_actions,
    )
