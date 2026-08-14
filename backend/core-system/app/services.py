from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.collectors.suricata import normalize as norm_suricata, read_new_events
from app.collectors.wazuh_opensearch import fetch_alerts
from app.canonical import canonicalize_event, to_legacy_event
from app.history.alert_history_store import AlertHistoryStore
from app.intelligence.orchestrator import SxdrIntelligenceEngine
from app.state.redis_store import RedisStore

logger = logging.getLogger("sxdr.service")


@dataclass
class ServiceContext:
    store: RedisStore
    correlator: Any
    incident_engine: Any
    settings: Any
    intelligence: Optional[SxdrIntelligenceEngine] = None



def _canonical_shadow_enabled() -> bool:
    value = os.getenv("SXDR_CANONICAL_SHADOW", "true").strip().lower()
    return value not in {"0", "false", "no", "off"}


def _canonicalize_legacy_batch(events: List[Dict[str, Any]], source: str) -> List[Dict[str, Any]]:
    """Canonical shadow path: normalize into CanonicalEvent, then convert back to legacy.

    If any event fails canonicalization, keep the original legacy event so Phase 1
    cannot break ingestion.
    """
    if not _canonical_shadow_enabled():
        return events

    out: List[Dict[str, Any]] = []
    failures = 0

    for ev in events:
        try:
            canonical = canonicalize_event(ev, source_hint=source)
            out.append(to_legacy_event(canonical))
        except Exception:
            failures += 1
            fallback = dict(ev)
            fallback.setdefault("source", source)
            out.append(fallback)

    if failures:
        logger.warning("Canonical shadow fallback - source=%s failures=%d total=%d", source, failures, len(events))

    return out

def _pick_ts(ev: Dict[str, Any]) -> str:
    for key in ("event_timestamp", "timestamp", "ingested_at"):
        value = ev.get(key)
        if value:
            return str(value)
    return datetime.now(timezone.utc).isoformat()


def _dedup_key(ev: Dict[str, Any]) -> str:
    return "|".join([
        str(ev.get("source") or ""),
        str(ev.get("agent") or ""),
        str(ev.get("src_ip") or ""),
        str(ev.get("dest_ip") or ""),
        str(ev.get("event_type") or ""),
        str(ev.get("rule") or ev.get("alert") or ""),
        _pick_ts(ev),
    ])



def _txt(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _lower(value: Any) -> str:
    return _txt(value).lower()


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(value)
    except Exception:
        return default


def _event_rule(ev: Dict[str, Any]) -> str:
    if _txt(ev.get("rule")):
        return _txt(ev.get("rule"))
    if _txt(ev.get("alert")):
        return _txt(ev.get("alert"))

    raw = ev.get("raw") or {}
    if isinstance(raw, dict):
        rule = raw.get("rule") or {}
        if isinstance(rule, dict):
            return _txt(rule.get("description") or rule.get("name"))
        alert = raw.get("alert") or {}
        if isinstance(alert, dict):
            return _txt(alert.get("signature") or alert.get("category"))

    return "Unknown"


def _event_groups(ev: Dict[str, Any]) -> List[str]:
    groups = ev.get("groups") or []
    if not groups:
        raw = ev.get("raw") or {}
        if isinstance(raw, dict):
            rule = raw.get("rule") or {}
            if isinstance(rule, dict):
                groups = rule.get("groups") or []
    if isinstance(groups, list):
        return [_lower(x) for x in groups]
    return []


def _event_severity(ev: Dict[str, Any]) -> int:
    sev = _to_int(ev.get("severity"), -1)
    if sev >= 0:
        return sev
    raw = ev.get("raw") or {}
    if isinstance(raw, dict):
        rule = raw.get("rule") or {}
        if isinstance(rule, dict):
            return _to_int(rule.get("level"), 0)
        alert = raw.get("alert") or {}
        if isinstance(alert, dict):
            return _to_int(alert.get("severity"), 0)
    return 0


def _raw_event_type(ev: Dict[str, Any]) -> str:
    raw = ev.get("raw") or {}
    if isinstance(raw, dict):
        return _lower(raw.get("event_type"))
    return ""


def _suricata_signature(ev: Dict[str, Any]) -> str:
    raw = ev.get("raw") or {}
    if isinstance(raw, dict):
        alert = raw.get("alert") or {}
        if isinstance(alert, dict):
            sig = _txt(alert.get("signature") or alert.get("category"))
            if sig:
                return sig
    return _txt(ev.get("signature"))


# كلمات تشير إلى إشارة أمنية حقيقية على الجهاز.
_WAZUH_SIGNAL_KEYWORDS = (
    "authentication failure",
    "authentication failed",
    "failed password",
    "invalid user",
    "brute force",
    "rootcheck",
    "rootkit",
    "trojan",
    "malware",
    "promiscuous",
    "sniffing",
    "apparmor",
    "selinux",
    "service exited due to a failure",
    "systemd: service exited",
    "agent disconnected",
    "agent stopped",
    "sca",
    "integrity",
    "syscheck",
    "file added",
    "file modified",
    "file deleted",
    "s-xdr test",
)


# أحداث تشغيلية كثيرة التكرار لا يجب أن تصنع قضية وحدها.
_WAZUH_NOISE_KEYWORDS = (
    "pam: login session opened",
    "pam: login session closed",
    "successful sudo to root executed",
    "session opened for user",
    "session closed for user",
    "sudo: session opened",
    "sudo: session closed",
    "received disconnect",
)


# ضجيج شبكة شائع جدًا في الديمو، لا يدخل correlation.
_NETWORK_NOISE_HOST_PARTS = (
    "connectivity-check.ubuntu.com",
    "telemetry.nextjs.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "snapcraft.io",
    "cdn.fwupd.org",
    "registry.npmjs.org",
    "clients6.google.com",
    "googleapis.com",
    "cloudfront.net",
    "openai.com",
    "oaiusercontent.com",
)


_NETWORK_SIGNAL_KEYWORDS = (
    "s-xdr test",
    "trojan",
    "malware",
    "exploit",
    "attack",
    "scan",
    "shell",
    "command",
    "cve-",
    "brute",
    "botnet",
    "policy",
    "dns tunneling",
    "suspicious",
    "sql injection",
    "xss",
)


def _mark_signal(ev: Dict[str, Any], accepted: bool, reason: str, score: int) -> Dict[str, Any]:
    out = dict(ev)
    out["sxdr_signal"] = bool(accepted)
    out["signal_reason"] = reason
    out["signal_score"] = score
    out.setdefault("noise_control", {})
    if isinstance(out["noise_control"], dict):
        out["noise_control"].update({"accepted": bool(accepted), "reason": reason, "score": score})
    return out


def _is_wazuh_signal(ev: Dict[str, Any]) -> Dict[str, Any] | None:
    rule = _event_rule(ev)
    rule_l = rule.lower()
    sev = _event_severity(ev)
    groups = set(_event_groups(ev))

    # أضف source للتوحيد مع باقي النظام.
    ev = dict(ev)
    ev.setdefault("source", "wazuh")

    if "s-xdr test" in rule_l:
        return _mark_signal(ev, True, "lab/test signal", 90)

    # إسقاط تفاصيل الجلسات العادية حتى لا يضيع المحلل.
    if any(k in rule_l for k in _WAZUH_NOISE_KEYWORDS) and sev < 8:
        return None

    if sev >= 9:
        return _mark_signal(ev, True, "critical wazuh severity", 95)

    if any(k in rule_l for k in _WAZUH_SIGNAL_KEYWORDS):
        # لا نقبل compliance منخفضة إلا إذا كانت بدرجة كافية.
        if "sca" in groups and sev < 7:
            return None
        return _mark_signal(ev, True, "wazuh security keyword", max(60, sev * 10))

    if "rootcheck" in groups and sev >= 4:
        return _mark_signal(ev, True, "wazuh rootcheck", max(65, sev * 10))

    if {"authentication_failed", "authentication_failures"} & groups and sev >= 4:
        return _mark_signal(ev, True, "wazuh authentication failure", max(60, sev * 10))

    if sev >= 7:
        return _mark_signal(ev, True, "high wazuh severity", max(70, sev * 10))

    return None


def _network_host_text(ev: Dict[str, Any]) -> str:
    raw = ev.get("raw") or {}
    parts = [
        _txt(ev.get("host")),
        _txt(ev.get("alert")),
        _txt(ev.get("rule")),
    ]
    if isinstance(raw, dict):
        dns = raw.get("dns") or {}
        http = raw.get("http") or {}
        tls = raw.get("tls") or {}
        if isinstance(dns, dict):
            parts.append(_txt(dns.get("rrname") or dns.get("query")))
            queries = dns.get("queries") or []
            if isinstance(queries, list):
                for q in queries[:2]:
                    if isinstance(q, dict):
                        parts.append(_txt(q.get("rrname")))
        if isinstance(http, dict):
            parts.append(_txt(http.get("hostname") or http.get("url")))
        if isinstance(tls, dict):
            parts.append(_txt(tls.get("sni")))
    return " ".join(x for x in parts if x).lower()


def _is_suricata_signal(ev: Dict[str, Any]) -> Dict[str, Any] | None:
    event_type = _lower(ev.get("event_type") or _raw_event_type(ev))
    rule = _event_rule(ev)
    rule_l = rule.lower()
    sev = _event_severity(ev)
    host_text = _network_host_text(ev)
    signature = _suricata_signature(ev)

    ev = dict(ev)
    ev.setdefault("source", "suricata")

    # Canonical/history root rule:
    # Suricata EVE alert/signature is a security signal before any operations
    # projection. DNS/HTTP/TLS telemetry still remains context unless explicitly
    # suspicious.
    if event_type == "alert" or signature:
        reason = "suricata security signature" if signature else "suricata alert"
        score = 80 if any(k in (rule_l + " " + signature.lower()) for k in _NETWORK_SIGNAL_KEYWORDS) else 70
        return _mark_signal(ev, True, reason, score)

    if ev.get("sxdr_signal") is True:
        return _mark_signal(ev, True, _txt(ev.get("signal_reason")) or "canonical suricata signal", max(65, _to_int(ev.get("signal_score"), 65)))

    # لا تدخل DNS/HTTP/TLS عادية إلى القضايا. تبقى في الـ raw history فقط.
    if event_type in {"dns", "http", "tls"}:
        if any(k in host_text for k in _NETWORK_SIGNAL_KEYWORDS):
            return _mark_signal(ev, True, "suspicious network telemetry", 55)
        return None

    # Suricata alert هو الإشارة الحقيقية، لكن نستبعد تنبيهات ضجيج واضحة جدًا إن لم تكن test/security.
    if event_type == "alert":
        if any(k in host_text for k in _NETWORK_NOISE_HOST_PARTS) and not any(k in rule_l for k in _NETWORK_SIGNAL_KEYWORDS):
            return None
        if any(k in rule_l for k in _NETWORK_SIGNAL_KEYWORDS):
            return _mark_signal(ev, True, "suricata security signature", 80)
        # في Suricata الرقم الأقل غالبًا أعلى خطورة، لذلك نقبل alert عمومًا.
        return _mark_signal(ev, True, "suricata alert", 70)

    return None


def _filter_security_signals(events: List[Dict[str, Any]], source: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for ev in events:
        try:
            if source == "wazuh":
                item = _is_wazuh_signal(ev)
            else:
                item = _is_suricata_signal(ev)
            if item:
                out.append(item)
        except Exception:
            # الفلتر لا يجب أن يكسر الـ ingestion.
            continue
    return out


def _trim_engine_window(events: List[Dict[str, Any]], max_total: int = 500, max_per_rule: int = 20) -> List[Dict[str, Any]]:
    """Keep enough evidence for correlation without letting one noisy rule dominate."""
    events = sorted(events, key=_pick_ts, reverse=True)
    per_key: Dict[str, int] = {}
    out: List[Dict[str, Any]] = []

    for ev in events:
        key = "|".join([
            _txt(ev.get("source")),
            _txt(ev.get("agent") or ev.get("host") or ev.get("hostname")),
            _txt(ev.get("src_ip")),
            _txt(ev.get("dest_ip")),
            _event_rule(ev),
        ])
        count = per_key.get(key, 0)
        if count >= max_per_rule:
            continue
        per_key[key] = count + 1
        out.append(ev)
        if len(out) >= max_total:
            break

    return out


def _merge_latest_window(existing: List[Dict[str, Any]], new_items: List[Dict[str, Any]], max_items: int = 1200) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    merged = list(new_items) + list(existing)
    merged.sort(key=_pick_ts, reverse=True)
    for item in merged:
        key = _dedup_key(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= max_items:
            break
    return out


def _ensure_intelligence(ctx: ServiceContext) -> SxdrIntelligenceEngine:
    if ctx.intelligence is None:
        ctx.intelligence = SxdrIntelligenceEngine(ctx.store)
    return ctx.intelligence


async def processing_loop(ctx: ServiceContext, stop_event: asyncio.Event) -> None:
    s = ctx.settings
    store = ctx.store
    engine = _ensure_intelligence(ctx)
    history = AlertHistoryStore()
    idle_streak = 0
    last_wazuh_poll = 0.0

    logger.info("🔄 Starting unified intelligence loop...")

    while not stop_event.is_set():
        idle_sleep_seconds = float(getattr(s, "poll_interval_seconds", 5))
        try:
            last_pos = store.get_suricata_pos()
            raw_sur, new_pos = read_new_events(s.suricata_eve_path, last_pos, max_lines=s.batch_size)
            if new_pos != last_pos:
                store.set_suricata_pos(new_pos)
            sur_norm = [norm_suricata(e) for e in raw_sur]

            wazuh_events: List[Dict[str, Any]] = []
            new_cursor_sort = None
            idle_wazuh_interval = 15.0
            now_monotonic = time.monotonic()
            should_poll_wazuh = idle_streak == 0 or (now_monotonic - last_wazuh_poll) >= idle_wazuh_interval
            if should_poll_wazuh:
                cursor_sort = store.get_wazuh_cursor_sort()
                wazuh_events, new_cursor_sort = fetch_alerts(
                    base_url=s.wazuh_indexer_url,
                    index_pattern=s.wazuh_index_pattern,
                    user=s.wazuh_indexer_user,
                    password=s.wazuh_indexer_password,
                    ssl_verify=s.wazuh_ssl_verify,
                    cursor_sort=cursor_sort,
                    size=s.batch_size,
                )
                last_wazuh_poll = now_monotonic
                if new_cursor_sort and new_cursor_sort != cursor_sort:
                    store.set_wazuh_cursor_sort(new_cursor_sort)

            # Canonical shadow mode:
            # Convert Wazuh/Suricata into CanonicalEvent v1, then back to the legacy
            # flat event shape expected by the current engine/API/UI. This gives us
            # stable canonical_event_id and canonical metadata without breaking old code.
            sur_pipeline = _canonicalize_legacy_batch(sur_norm, "suricata")
            waz_pipeline = _canonicalize_legacy_batch(wazuh_events, "wazuh")

            # Persistent S-XDR alert history:
            # Write the canonical legacy view, not the pre-canonical raw/normalized lists.
            # This preserves canonical_event_id/canonical for rebuild-index and API samples.
            written = 0
            try:
                written = history.append_many(list(waz_pipeline) + list(sur_pipeline))
                if written:
                    store.incr("alert_history_written", written)
            except Exception as hist_error:
                logger.warning("Persistent alert history append failed: %s", hist_error)

            # Smart ingestion filtering:
            # Keep raw history above, but only pass actionable signals into live cache/correlation.
            sur_signals = _filter_security_signals(sur_pipeline, "suricata")
            waz_signals = _filter_security_signals(waz_pipeline, "wazuh")
            signal_count = len(sur_signals) + len(waz_signals)
            raw_count = len(sur_norm) + len(wazuh_events)

            if written and signal_count:
                try:
                    from app.operations import stabilizer_engine as _sxdr_phase10_st
                    _sxdr_phase10_st.mark_operations_index_dirty(reason="security_signal_append", written=signal_count)
                except Exception as _sxdr_phase10_refresh_error:
                    logger.warning("Phase 10 dirty marker failed: %s", _sxdr_phase10_refresh_error)

            recent_sur = _merge_latest_window(store.get_latest("suricata"), sur_signals, max_items=350)
            recent_waz = _merge_latest_window(store.get_latest("wazuh"), waz_signals, max_items=500)
            store.cache_latest("suricata", recent_sur, ttl_seconds=600)
            store.cache_latest("wazuh", recent_waz, ttl_seconds=600)

            if sur_norm:
                store.incr("suricata_events_processed", len(sur_norm))
                store.incr("suricata_signals_accepted", len(sur_signals))
                store.incr("suricata_noise_dropped", max(0, len(sur_norm) - len(sur_signals)))
            if wazuh_events:
                store.incr("wazuh_events_processed", len(wazuh_events))
                store.incr("wazuh_signals_accepted", len(waz_signals))
                store.incr("wazuh_noise_dropped", max(0, len(wazuh_events) - len(waz_signals)))

            dirty_marker_exists = False
            try:
                from app.operations import stabilizer_engine as _sxdr_idle_st
                state = _sxdr_idle_st.operations_index_refresh_state()
                dirty_marker_exists = bool(state.get("dirty")) if isinstance(state, dict) else False
            except Exception:
                dirty_marker_exists = False

            if signal_count == 0:
                idle_streak = min(idle_streak + 1, 3)
                idle_sleep_seconds = 5.0 if (dirty_marker_exists or raw_count) else 10.0 + (idle_streak * 2.0)
            else:
                idle_streak = 0
                combined_recent = _trim_engine_window(recent_waz + recent_sur, max_total=500, max_per_rule=20)
                intel = engine.process_recent_window(combined_recent)

                store.set_active_correlations([
                    {
                        "source_ip": p.get("entity_key"),
                        "event_count": p.get("count", 0),
                        "severity_sum": p.get("max_severity", 0) * p.get("count", 0),
                        "events": p.get("events", []),
                        "correlated_at": datetime.now(timezone.utc).isoformat(),
                    }
                    for p in intel["patterns"][:100]
                ], ttl_seconds=300)

                if intel["cases"]:
                    store.incr("incidents_created", len(intel["cases"]))
                    store.incr("correlated_events", len(intel["patterns"]))

                if sur_norm or wazuh_events or signal_count or intel["cases"] or intel["recommendations"]:
                    logger.info(
                        "📊 Engine - Suricata(raw/signal): %d/%d | Wazuh(raw/signal): %d/%d | Canonical: %s | Patterns: %d | Cases: %d | Recs: %d",
                        len(sur_norm), len(sur_signals), len(wazuh_events), len(waz_signals), "on" if _canonical_shadow_enabled() else "off", len(intel["patterns"]), len(intel["cases"]), len(intel["recommendations"]),
                    )

        except Exception as e:
            logger.exception("Unified intelligence loop error: %s", e)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=idle_sleep_seconds)
        except asyncio.TimeoutError:
            pass

# Phase 2.0: Policy Engine wrapper.
# This enriches canonical legacy events with classification/risk/explanation
# without changing collectors, Redis, API routes, or frontend.
try:
    from app.canonical.policy_engine import enrich_legacy_event as _sxdr_policy_enrich_legacy_event

    if "_sxdr_phase2_policy_wrapped" not in globals():
        _sxdr_phase2_policy_wrapped = True
        _sxdr_canonicalize_legacy_batch_phase2_base = _canonicalize_legacy_batch

        def _canonicalize_legacy_batch(events, source):
            out = _sxdr_canonicalize_legacy_batch_phase2_base(events, source)
            return [
                _sxdr_policy_enrich_legacy_event(x) if isinstance(x, dict) else x
                for x in out
            ]
except Exception as _sxdr_policy_error:
    logger.warning("Phase 2.0 policy wrapper disabled: %s", _sxdr_policy_error)

# Phase 2.1: Auto Operations Index Refresh.
# Purpose:
# - eliminate manual /operations/rebuild-index during normal operation
# - keep the UI reading a hot materialized index
# - run in a background thread every SXDR_AUTO_INDEX_REFRESH_SECONDS seconds
try:
    import asyncio as _sxdr_asyncio
    import os as _sxdr_os
    import time as _sxdr_time
    from app.operations import stabilizer_engine as _sxdr_stabilizer_engine

    _sxdr_auto_index_task = None
    _sxdr_auto_index_running = False
    _sxdr_auto_index_last_ok = 0.0

    def _sxdr_bool_env(name: str, default: str = "true") -> bool:
        return str(_sxdr_os.getenv(name, default)).strip().lower() not in {"0", "false", "no", "off"}

    def _sxdr_int_env(name: str, default: int, min_value: int = 1) -> int:
        try:
            return max(min_value, int(float(_sxdr_os.getenv(name, str(default)))))
        except Exception:
            return default

    async def _sxdr_auto_index_refresh_loop() -> None:
        global _sxdr_auto_index_running, _sxdr_auto_index_last_ok

        # small delay so core startup and collectors settle first
        await _sxdr_asyncio.sleep(8)

        while True:
            interval = _sxdr_int_env("SXDR_AUTO_INDEX_REFRESH_SECONDS", 30, 10)
            await _sxdr_asyncio.sleep(interval)

            if not _sxdr_bool_env("SXDR_AUTO_INDEX_REFRESH", "true"):
                continue

            if _sxdr_auto_index_running:
                continue

            _sxdr_auto_index_running = True
            started = _sxdr_time.time()

            try:
                period = _sxdr_os.getenv("SXDR_AUTO_INDEX_PERIOD", "7d")
                limit = _sxdr_int_env("SXDR_AUTO_INDEX_LIMIT", 25000, 1000)

                # Phase 12: dirty-only auto refresh.
                # If no new events have marked the operations index dirty, do not rebuild 25k events.
                try:
                    _sxdr_phase12_state = _sxdr_stabilizer_engine.operations_index_refresh_state()
                    try:
                        _sxdr_auto_result = await _sxdr_asyncio.to_thread(
                            _sxdr_stabilizer_engine.run_safe_auto_response_cycle,
                            period,
                        )
                        if isinstance(_sxdr_auto_result, dict) and _sxdr_auto_result.get("total"):
                            logger.info(
                                "Safe auto response cycle executed | period=%s total=%s",
                                period,
                                _sxdr_auto_result.get("total"),
                            )
                    except Exception as _sxdr_safe_auto_error:
                        logger.warning("Safe auto response cycle failed: %s", _sxdr_safe_auto_error)
                    if isinstance(_sxdr_phase12_state, dict) and not _sxdr_phase12_state.get("dirty"):
                        _sxdr_auto_index_last_ok = _sxdr_time.time()
                        continue
                except Exception as _sxdr_phase12_state_error:
                    logger.debug("Phase 12 dirty-state check failed; continuing refresh: %s", _sxdr_phase12_state_error)

                index = await _sxdr_asyncio.to_thread(
                    _sxdr_stabilizer_engine.rebuild_index,
                    period,
                    limit,
                )

                if not isinstance(index, dict) or index.get("type") != "operations_standard_index":
                    logger.info(
                        "🧭 Auto operations index refresh skipped | period=%s limit=%s status=%s reason=%s elapsed_ms=%s",
                        period,
                        limit,
                        index.get("type") if isinstance(index, dict) else type(index).__name__,
                        index.get("reason") if isinstance(index, dict) else "non_index_result",
                        int((_sxdr_time.time() - started) * 1000),
                    )
                    continue

                _sxdr_refresh_meta = index.get("_refresh") if isinstance(index.get("_refresh"), dict) else {}
                if _sxdr_refresh_meta.get("skipped") is True:
                    logger.info(
                        "🧭 Auto operations index refresh skipped | period=%s limit=%s reason=%s groups=%s events=%s elapsed_ms=%s",
                        period,
                        limit,
                        _sxdr_refresh_meta.get("reason") or "skipped_refresh",
                        len(index.get("groups") or []),
                        len(index.get("events") or []),
                        int((_sxdr_time.time() - started) * 1000),
                    )
                    continue

                try:
                    _sxdr_auto_result = await _sxdr_asyncio.to_thread(
                        _sxdr_stabilizer_engine.run_safe_auto_response_cycle,
                        period,
                        index,
                    )
                    if isinstance(_sxdr_auto_result, dict) and _sxdr_auto_result.get("total"):
                        logger.info(
                            "Safe auto response cycle executed after rebuild | period=%s total=%s",
                            period,
                            _sxdr_auto_result.get("total"),
                        )
                except Exception as _sxdr_safe_auto_error:
                    logger.warning("Safe auto response post-rebuild cycle failed: %s", _sxdr_safe_auto_error)

                # Phase 14: materialize light cases index after index rebuild.
                try:
                    import json as _sxdr_p14_json
                    from pathlib import Path as _sxdr_p14_Path
                    from datetime import datetime as _sxdr_p14_datetime, timezone as _sxdr_p14_timezone

                    def _sxdr_p14_items(v):
                        if isinstance(v, list):
                            return [x for x in v if isinstance(x, dict)]
                        if isinstance(v, dict):
                            if isinstance(v.get("items"), list):
                                return [x for x in v.get("items") if isinstance(x, dict)]
                            if isinstance(v.get("cases"), list):
                                return [x for x in v.get("cases") if isinstance(x, dict)]
                            return [x for x in v.values() if isinstance(x, dict)]
                        return []

                    raw_cases = index.get("cases") if isinstance(index, dict) else []
                    rows = _sxdr_p14_items(raw_cases)

                    slim_rows = []
                    for c in rows[:500]:
                        cid = c.get("id") or c.get("case_id")
                        if not cid:
                            continue

                        groups = _sxdr_p14_items(c.get("groups"))
                        host_groups_raw = c.get("host_groups")
                        network_groups_raw = c.get("network_groups")
                        host_groups = _sxdr_p14_items(host_groups_raw)
                        network_groups = _sxdr_p14_items(network_groups_raw)

                        gids = c.get("group_ids") if isinstance(c.get("group_ids"), list) else []
                        if not gids:
                            gids = [
                                g.get("id") or g.get("group_id") or g.get("aggregation_key")
                                for g in (groups + host_groups + network_groups)
                                if isinstance(g, dict) and (g.get("id") or g.get("group_id") or g.get("aggregation_key"))
                            ]

                        slim_rows.append({
                            "id": cid,
                            "case_id": c.get("case_id") or cid,
                            "title_ar": c.get("title_ar") or c.get("title") or "قضية أمنية",
                            "asset": c.get("asset"),
                            "status": c.get("status"),
                            "case_type": c.get("case_type"),
                            "risk_score": c.get("risk_score"),
                            "risk_level": c.get("risk_level"),
                            "confidence_score": c.get("confidence_score") if c.get("confidence_score") is not None else c.get("readiness_score"),
                            "readiness_score": c.get("readiness_score"),
                            "updated_at": c.get("updated_at") or c.get("last_seen"),
                            "why_opened": c.get("why_opened"),
                            "case_reason_ar": c.get("case_reason_ar"),
                            "next_best_action_ar": c.get("next_best_action_ar"),
                            "evidence_count": c.get("evidence_count"),
                            "group_ids": [str(x) for x in gids if x],
                            "host_groups_count": len(host_groups) if host_groups else (host_groups_raw if isinstance(host_groups_raw, int) else 0),
                            "network_groups_count": len(network_groups) if network_groups else (network_groups_raw if isinstance(network_groups_raw, int) else 0),
                            "effective_sources": c.get("effective_sources") if isinstance(c.get("effective_sources"), list) else [],
                            "recommended_responses": c.get("recommended_responses") if isinstance(c.get("recommended_responses"), list) else [],
                            "possible_guarded_responses": c.get("possible_guarded_responses") if isinstance(c.get("possible_guarded_responses"), list) else [],
                            "is_hybrid": bool(c.get("is_hybrid")),
                        })

                    out = {
                        "type": "operations_cases",
                        "period": period,
                        "generated_at": _sxdr_p14_datetime.now(_sxdr_p14_timezone.utc).isoformat(),
                        "items": slim_rows,
                        "total": len(slim_rows),
                        "cache": {
                            "status": "worker-materialized",
                            "note": "phase14-light-cases-index",
                        },
                    }

                    fp = _sxdr_p14_Path("/app/data/operations_cases_list_index.json")
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    tmp = fp.with_suffix(".json.tmp")
                    tmp.write_text(_sxdr_p14_json.dumps(out, ensure_ascii=False), encoding="utf-8")
                    tmp.replace(fp)
                    logger.info("🧾 Light cases index materialized | cases=%s", len(slim_rows))
                except Exception as _sxdr_p14_error:
                    logger.warning("Phase 14 materialize light cases index failed: %s", _sxdr_p14_error)

                _sxdr_auto_index_last_ok = _sxdr_time.time()
                logger.info(
                    "🧭 Auto operations index refreshed | period=%s limit=%s groups=%s events=%s built_ms=%s elapsed_ms=%s",
                    period,
                    limit,
                    len(index.get("groups") or []),
                    len(index.get("events") or []),
                    index.get("built_in_ms"),
                    int((_sxdr_time.time() - started) * 1000),
                )

            except Exception as auto_index_error:
                logger.warning("Auto operations index refresh failed: %s", auto_index_error)

            finally:
                _sxdr_auto_index_running = False

    if "_sxdr_phase2_1_processing_loop_wrapped" not in globals():
        _sxdr_phase2_1_processing_loop_wrapped = True
        _sxdr_processing_loop_phase2_1_base = processing_loop

        async def processing_loop(*args, **kwargs):
            global _sxdr_auto_index_task

            if _sxdr_bool_env("SXDR_AUTO_INDEX_REFRESH", "true"):
                try:
                    if _sxdr_auto_index_task is None or _sxdr_auto_index_task.done():
                        _sxdr_auto_index_task = _sxdr_asyncio.create_task(_sxdr_auto_index_refresh_loop())
                        logger.info(
                            "🧭 Dirty-only operations index refresh enabled | check_every=%ss",
                            _sxdr_int_env("SXDR_AUTO_INDEX_REFRESH_SECONDS", 30, 10),
                        )
                except Exception as task_error:
                    logger.warning("Could not start auto index refresh task: %s", task_error)

            return await _sxdr_processing_loop_phase2_1_base(*args, **kwargs)

except Exception as _sxdr_auto_index_setup_error:
    logger.warning("Phase 2.1 auto index refresh setup failed: %s", _sxdr_auto_index_setup_error)


# Phase 8B: Safe Autopilot Worker
# Runs only safe actions automatically for high-confidence critical cases.
# It never executes guarded/dangerous actions such as scan/isolate/block.
try:
    if "_sxdr_phase8b_safe_autopilot_started" not in globals():
        _sxdr_phase8b_safe_autopilot_started = True

        import json as _sxdr_p8_json
        import os as _sxdr_p8_os
        import threading as _sxdr_p8_threading
        import time as _sxdr_p8_time
        import urllib.request as _sxdr_p8_request
        import urllib.error as _sxdr_p8_error
        from pathlib import Path as _sxdr_p8_Path
        from datetime import datetime as _sxdr_p8_datetime, timezone as _sxdr_p8_timezone

        _SXDR_P8_AUTOPILOT_ENABLED = _sxdr_p8_os.environ.get("SXDR_SAFE_AUTOPILOT", "1") == "1"
        _SXDR_P8_AUTOPILOT_INTERVAL = int(_sxdr_p8_os.environ.get("SXDR_SAFE_AUTOPILOT_INTERVAL", "30"))
        _SXDR_P8_AUTOPILOT_BASE = _sxdr_p8_os.environ.get("SXDR_SAFE_AUTOPILOT_BASE", "http://127.0.0.1:8000")
        _SXDR_P8_ALLOWED_ACTIONS = {
            x.strip()
            for x in _sxdr_p8_os.environ.get(
                "SXDR_SAFE_AUTOPILOT_ACTIONS",
                "check_agent,collect_evidence,add_watchlist",
            ).split(",")
            if x.strip()
        }
        _SXDR_P8_MIN_RISK = int(_sxdr_p8_os.environ.get("SXDR_SAFE_AUTOPILOT_MIN_RISK", "80"))
        _SXDR_P8_MIN_CONFIDENCE = int(_sxdr_p8_os.environ.get("SXDR_SAFE_AUTOPILOT_MIN_CONFIDENCE", "80"))

        def _sxdr_p8_now():
            return _sxdr_p8_datetime.now(_sxdr_p8_timezone.utc).isoformat()

        def _sxdr_p8_data_dir():
            return _sxdr_p8_Path(__file__).resolve().parents[1] / "data" / "autopilot"

        def _sxdr_p8_state_path():
            return _sxdr_p8_data_dir() / "safe_autopilot_state.json"

        def _sxdr_p8_read_state():
            p = _sxdr_p8_state_path()
            try:
                if p.exists():
                    data = _sxdr_p8_json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        data.setdefault("executed", {})
                        data.setdefault("blocked", {})
                        data.setdefault("last_run", {})
                        return data
            except Exception:
                pass
            return {"type": "safe_autopilot_state", "executed": {}, "blocked": {}, "last_run": {}}

        def _sxdr_p8_write_state(state):
            p = _sxdr_p8_state_path()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(_sxdr_p8_json.dumps(state, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

        def _sxdr_p8_get(path):
            with _sxdr_p8_request.urlopen(_SXDR_P8_AUTOPILOT_BASE.rstrip("/") + path, timeout=8) as resp:
                return _sxdr_p8_json.loads(resp.read().decode("utf-8"))

        def _sxdr_p8_post(path, body):
            data = _sxdr_p8_json.dumps(body, ensure_ascii=False).encode("utf-8")
            req = _sxdr_p8_request.Request(
                _SXDR_P8_AUTOPILOT_BASE.rstrip("/") + path,
                data=data,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with _sxdr_p8_request.urlopen(req, timeout=20) as resp:
                return _sxdr_p8_json.loads(resp.read().decode("utf-8"))

        def _sxdr_p8_s(v, default=""):
            try:
                if v is None or v == "":
                    return default
                return str(v)
            except Exception:
                return default

        def _sxdr_p8_n(v, default=0):
            try:
                return int(float(v))
            except Exception:
                return default

        def _sxdr_p8_items(payload):
            if isinstance(payload, dict):
                for key in ("items", "response", "cases"):
                    if isinstance(payload.get(key), list):
                        return payload[key]
            return []

        def _sxdr_p8_case_map(cases_payload):
            out = {}
            for c in _sxdr_p8_items(cases_payload):
                if isinstance(c, dict):
                    cid = _sxdr_p8_s(c.get("id") or c.get("case_id"))
                    if cid:
                        out[cid] = c
            return out

        def _sxdr_p8_eligible(decision, case):
            action = _sxdr_p8_s(decision.get("action"))
            status = _sxdr_p8_s(decision.get("status")).lower()
            safety = _sxdr_p8_s(decision.get("safety_level") or decision.get("safety"), "safe").lower()
            if action not in _SXDR_P8_ALLOWED_ACTIONS:
                return False, "action_not_allowed_for_autopilot"
            if safety != "safe":
                return False, "safety_level_not_safe"
            if status not in {"ready", "queued", "pending"}:
                return False, "decision_not_ready"
            if not case:
                return False, "case_not_found"
            if _sxdr_p8_n(case.get("risk_score")) < _SXDR_P8_MIN_RISK:
                return False, "risk_below_threshold"
            if _sxdr_p8_n(case.get("confidence_score")) < _SXDR_P8_MIN_CONFIDENCE:
                return False, "confidence_below_threshold"
            if _sxdr_p8_s(case.get("status")).lower() in {"closed", "resolved"}:
                return False, "case_closed"
            return True, "eligible_safe_autopilot"

        def _sxdr_p8_run_once():
            state = _sxdr_p8_read_state()
            state["last_run"] = {"started_at": _sxdr_p8_now(), "ok": False}
            try:
                cases = _sxdr_p8_get("/operations/cases")
                response = _sxdr_p8_get("/operations/response")
                cmap = _sxdr_p8_case_map(cases)
                decisions = [x for x in _sxdr_p8_items(response) if isinstance(x, dict)]

                executed_now = []
                blocked_now = []
                for d in decisions:
                    did = _sxdr_p8_s(d.get("id"))
                    if not did:
                        continue
                    if did in state.get("executed", {}):
                        continue

                    cid = _sxdr_p8_s(d.get("case_id"))
                    case = cmap.get(cid)
                    ok, reason = _sxdr_p8_eligible(d, case)
                    if not ok:
                        state.setdefault("blocked", {})[did] = {
                            "decision_id": did,
                            "case_id": cid,
                            "action": d.get("action"),
                            "reason": reason,
                            "checked_at": _sxdr_p8_now(),
                        }
                        blocked_now.append(did)
                        continue

                    body = {
                        "actor": "sxdr-autopilot",
                        "reason": "تنفيذ تلقائي آمن لقضية عالية الخطر والثقة. لا يتم تنفيذ الإجراءات المحمية أو الخطيرة تلقائيًا.",
                        "autopilot": True,
                        "policy": {
                            "version": "sxdr.safe_autopilot.v1",
                            "min_risk": _SXDR_P8_MIN_RISK,
                            "min_confidence": _SXDR_P8_MIN_CONFIDENCE,
                            "allowed_actions": sorted(_SXDR_P8_ALLOWED_ACTIONS),
                        },
                    }
                    try:
                        result = _sxdr_p8_post(f"/operations/response/{did}", body)
                        state.setdefault("executed", {})[did] = {
                            "decision_id": did,
                            "case_id": cid,
                            "action": d.get("action"),
                            "executed_at": _sxdr_p8_now(),
                            "result_ok": bool(result.get("ok")) if isinstance(result, dict) else False,
                            "result_status": result.get("status") if isinstance(result, dict) else "unknown",
                        }
                        executed_now.append(did)
                    except Exception as e:
                        state.setdefault("blocked", {})[did] = {
                            "decision_id": did,
                            "case_id": cid,
                            "action": d.get("action"),
                            "reason": f"execution_error:{e}",
                            "checked_at": _sxdr_p8_now(),
                        }

                state["last_run"] = {
                    "ok": True,
                    "finished_at": _sxdr_p8_now(),
                    "enabled": _SXDR_P8_AUTOPILOT_ENABLED,
                    "executed_now": executed_now,
                    "blocked_now_count": len(blocked_now),
                    "allowed_actions": sorted(_SXDR_P8_ALLOWED_ACTIONS),
                    "min_risk": _SXDR_P8_MIN_RISK,
                    "min_confidence": _SXDR_P8_MIN_CONFIDENCE,
                }
                _sxdr_p8_write_state(state)
                if executed_now:
                    try:
                        logger.info("Safe autopilot executed decisions: %s", executed_now)
                    except Exception:
                        pass
            except Exception as e:
                state["last_run"] = {"ok": False, "error": str(e), "finished_at": _sxdr_p8_now()}
                _sxdr_p8_write_state(state)

        def _sxdr_p8_loop():
            if not _SXDR_P8_AUTOPILOT_ENABLED:
                try:
                    logger.info("Safe autopilot disabled via SXDR_SAFE_AUTOPILOT=0")
                except Exception:
                    pass
                return
            # Wait until API is ready after Uvicorn startup.
            _sxdr_p8_time.sleep(12)
            try:
                logger.info("Safe autopilot enabled | interval=%ss actions=%s", _SXDR_P8_AUTOPILOT_INTERVAL, sorted(_SXDR_P8_ALLOWED_ACTIONS))
            except Exception:
                pass
            while True:
                _sxdr_p8_run_once()
                _sxdr_p8_time.sleep(max(15, _SXDR_P8_AUTOPILOT_INTERVAL))

        _sxdr_p8_threading.Thread(target=_sxdr_p8_loop, daemon=True, name="sxdr-safe-autopilot").start()

except Exception as _sxdr_phase8b_error:
    try:
        logger.warning("Phase 8B Safe Autopilot disabled: %s", _sxdr_phase8b_error)
    except Exception:
        pass
