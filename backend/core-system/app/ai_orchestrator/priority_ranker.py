from __future__ import annotations

from typing import Dict, List


def compute_priority_delta(
    case_item: Dict,
    recommendations: List[Dict],
    similar_cases: List[Dict],
    watch_agents: List[str],
    watch_ips: List[str],
) -> int:
    delta = 0

    target_type = case_item.get("target_type")
    target_value = str(case_item.get("target_value") or "").lower()
    risk_level = str(case_item.get("risk_level") or "").lower()
    confidence = float(case_item.get("confidence") or 0)

    if target_type == "agent" and target_value in {x.lower() for x in watch_agents}:
        delta += 10
    if target_type == "ip" and target_value in {x.lower() for x in watch_ips}:
        delta += 10

    if risk_level == "critical":
        delta += 15
    elif risk_level == "high":
        delta += 8

    if confidence >= 0.90:
        delta += 6
    elif confidence >= 0.75:
        delta += 3

    if similar_cases:
        delta += min(len(similar_cases) * 2, 6)

    if recommendations and recommendations[0].get("mode") == "auto":
        delta += 3

    return delta


def final_priority_score(case_item: Dict, delta: int) -> int:
    base = int(case_item.get("risk_score") or 0)
    return min(base + delta, 100)
