from __future__ import annotations

from typing import Optional

from app.response.models import Recommendation


def decide_response_mode(rec: Recommendation) -> Optional[str]:
    """
    Return:
      - "auto"   -> safe to auto-execute
      - "manual" -> requires analyst approval
      - None     -> do not enqueue

    Policy v2:
    - no_action => ignore
    - add_watchlist:
        * high   => auto
        * medium => manual
        * low    => ignore
    - block_ip:
        * high   => manual
        * else   => ignore
    - investigate_agent:
        * medium/high => manual
    """

    action = (rec.action or "").strip().lower()
    target_type = (rec.target_type or "").strip().lower()
    risk = (rec.risk or "").strip().lower()

    if action == "no_action":
        return None

    if action == "add_watchlist" and target_type in {"ip", "agent"}:
        if risk == "high":
            return "auto"
        if risk == "medium":
            return "manual"
        return None

    if action == "block_ip" and target_type == "ip":
        if risk == "high":
            return "manual"
        return None

    if action == "investigate_agent" and target_type == "agent":
        if risk in {"medium", "high"}:
            return "manual"
        return None

    if risk in {"medium", "high"}:
        return "manual"

    return None