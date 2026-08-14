"""Canonical event layer for S-XDR.

This package is intentionally additive. It does not replace existing legacy event
contracts yet; it creates a canonical representation and a legacy compatibility
view so the current API/UI/Redis flow keeps working.
"""

from .events import canonicalize_event, canonicalize_wazuh, canonicalize_suricata, stable_event_id
from .legacy_adapter import to_legacy_event

__all__ = [
    "canonicalize_event",
    "canonicalize_wazuh",
    "canonicalize_suricata",
    "stable_event_id",
    "to_legacy_event",
]
