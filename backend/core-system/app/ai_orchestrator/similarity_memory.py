from __future__ import annotations

from typing import Any, Dict, List


def _score(current_case: Dict[str, Any], other_case: Dict[str, Any]) -> float:
    score = 0.0

    if current_case.get("case_type") == other_case.get("case_type"):
        score += 0.45

    if current_case.get("target_type") == other_case.get("target_type"):
        score += 0.10

    current_families = set(current_case.get("families") or [])
    other_families = set(other_case.get("families") or [])
    if current_families and other_families:
        overlap = len(current_families & other_families)
        score += min(overlap * 0.08, 0.24)

    current_sources = set(current_case.get("sources") or [])
    other_sources = set(other_case.get("sources") or [])
    if current_sources and other_sources:
        overlap = len(current_sources & other_sources)
        score += min(overlap * 0.05, 0.10)

    if (current_case.get("risk_level") or "") == (other_case.get("risk_level") or ""):
        score += 0.08

    return round(min(score, 0.97), 2)


def find_similar_cases(current_case: Dict[str, Any], all_cases: List[Dict[str, Any]], limit: int = 3) -> List[Dict[str, Any]]:
    scored: List[Dict[str, Any]] = []

    for item in all_cases:
        if item.get("id") == current_case.get("id"):
            continue
        sim = _score(current_case, item)
        if sim < 0.20:
            continue
        scored.append(
            {
                "id": item.get("id"),
                "title_ar": item.get("title_ar"),
                "case_type": item.get("case_type"),
                "risk_level": item.get("risk_level"),
                "similarity": sim,
            }
        )

    scored.sort(key=lambda x: x["similarity"], reverse=True)
    return scored[:limit]
