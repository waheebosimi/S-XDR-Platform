from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Set
import ipaddress


@dataclass
class IncidentPolicy:
    # ─────────────────────────────────────────────────────────────
    # Core dedup controls
    # ─────────────────────────────────────────────────────────────
    cooldown_seconds: int = 600          # do not open same key again within this window after open/close
    bucket_seconds: int = 0              # optional time bucketing; keep 0 for strongest dedup

    # ─────────────────────────────────────────────────────────────
    # Opening gates (production)
    # ─────────────────────────────────────────────────────────────
    min_event_count_to_open: int = 30
    min_severity_sum_to_open: int = 120
    min_distinct_event_types: int = 2

    # ─────────────────────────────────────────────────────────────
    # Lifecycle
    # ─────────────────────────────────────────────────────────────
    auto_close_seconds: int = 1800       # auto-close if not updated for this long

    # ─────────────────────────────────────────────────────────────
    # Evidence / payload control
    # ─────────────────────────────────────────────────────────────
    max_evidence: int = 50
    store_raw: bool = False             # production default: do NOT store raw payloads

    # ─────────────────────────────────────────────────────────────
    # Optional allowlist (suppress noisy sources)
    # ─────────────────────────────────────────────────────────────
    allowlist_source_ips: Set[str] = field(default_factory=set)
    allowlist_source_cidrs: Set[str] = field(default_factory=set)  # e.g. {"192.168.0.0/16"}

    # ─────────────────────────────────────────────────────────────
    # Noise suppression defaults (production-friendly)
    # ─────────────────────────────────────────────────────────────
    suppress_dns_unknown: bool = True    # dns without a real alert/signature
    suppress_mdns: bool = True           # mdns broadcast noise (224.0.0.251:5353)
    suppress_reverse_ptr: bool = True    # in-addr.arpa PTR noise
    suppress_flow: bool = True           # plain flow records are usually noise

    def _ip_in_allowlist_cidrs(self, ip_s: str) -> bool:
        if not self.allowlist_source_cidrs:
            return False
        try:
            ip = ipaddress.ip_address(ip_s)
        except Exception:
            return False
        for c in self.allowlist_source_cidrs:
            try:
                net = ipaddress.ip_network(c, strict=False)
                if ip in net:
                    return True
            except Exception:
                continue
        return False

    def is_suppressed(self, correlation: Dict[str, Any]) -> bool:
        ip = (correlation.get("source_ip") or correlation.get("src_ip") or "").strip()
        if not ip:
            return False
        if ip in self.allowlist_source_ips:
            return True
        if self._ip_in_allowlist_cidrs(ip):
            return True
        return False

    def is_noise_event(self, ev: Dict[str, Any]) -> bool:
        et = (ev.get("event_type") or "").lower()
        alert = (ev.get("alert") or "").lower()
        dest_ip = (ev.get("dest_ip") or "").strip()
        src_port = ev.get("src_port")
        dest_port = ev.get("dest_port")

        # mdns: UDP 5353 to 224.0.0.251
        if self.suppress_mdns:
            if dest_ip in ("224.0.0.251", "224.0.0.252"):
                return True
            if (src_port == 5353) or (dest_port == 5353):
                return True

        # dns without real signature/alert
        if et == "dns" and self.suppress_dns_unknown:
            if alert in ("unknown", "", "none"):
                return True

        # reverse PTR noise (common)
        if et == "dns" and self.suppress_reverse_ptr:
            raw = ev.get("raw") or {}
            try:
                dns = raw.get("dns") or {}
                queries = dns.get("queries") or []
                if queries and isinstance(queries, list):
                    rrname = (queries[0].get("rrname") or "").lower()
                    rrtype = (queries[0].get("rrtype") or "").upper()
                    if rrtype == "PTR" and rrname.endswith(".in-addr.arpa"):
                        return True
            except Exception:
                # ignore parse errors
                pass

        # common flow noise: ignore plain flow records without alert
        if et == "flow" and self.suppress_flow:
            return True

        return False

    def compact_event(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        keep = {
            "type": ev.get("type"),
            "timestamp": ev.get("timestamp"),
            "event_type": ev.get("event_type"),
            "src_ip": ev.get("src_ip"),
            "dest_ip": ev.get("dest_ip"),
            "proto": ev.get("proto"),
            "alert": ev.get("alert"),
            "severity": ev.get("severity"),
        }

        # optional ports if present
        if "src_port" in ev:
            keep["src_port"] = ev.get("src_port")
        if "dest_port" in ev:
            keep["dest_port"] = ev.get("dest_port")

        if self.store_raw:
            keep["raw"] = ev.get("raw")

        return keep