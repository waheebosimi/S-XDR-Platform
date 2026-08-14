#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
sys.path.insert(0, str(ROOT))

failures: List[str] = []
warnings: List[str] = []

def fail(msg: str) -> None:
    failures.append(msg)

def warn(msg: str) -> None:
    warnings.append(msg)

def check(cond: bool, msg: str) -> None:
    if not cond:
        fail(msg)

def load_fixture(name: str) -> Dict[str, Any]:
    p = ROOT / "tests" / "fixtures" / name
    return json.loads(p.read_text(encoding="utf-8"))

def fetch_json(url: str, timeout: int = 5) -> Dict[str, Any]:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))

def has_text(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())

def test_policy_engine() -> None:
    from app.canonical.policy_engine import classify_event, enrich_legacy_event

    prom = classify_event(load_fixture("wazuh_promiscuous.json"))
    check(prom.get("classification") == "critical_signal", "Wazuh promiscuous must be critical_signal")
    check(int(prom.get("risk_score", 0)) >= 75, "Wazuh promiscuous risk must be >= 75")
    check(prom.get("risk_level") in {"high", "critical"}, "Wazuh promiscuous risk level must be high/critical")
    check(has_text(prom.get("explanation_ar")), "Wazuh promiscuous must have Arabic explanation")
    check(prom.get("policy_decision") == "promote", "Wazuh promiscuous must be promoted")

    auth = classify_event(load_fixture("wazuh_auth_failure.json"))
    check(auth.get("classification") in {"security_signal", "security_context", "operational_signal"}, "Auth failure classification must be security-related")
    check(int(auth.get("risk_score", 0)) >= 45, "Auth failure risk must be >= 45")
    check(has_text(auth.get("explanation_ar")), "Auth failure must have Arabic explanation")

    dns = classify_event(load_fixture("suricata_dns_noise.json"))
    check(dns.get("classification") == "noise", "Known DNS telemetry must be classified as noise")
    check(dns.get("policy_decision") == "suppress", "Known DNS telemetry must be suppressed")
    check(int(dns.get("risk_score", 100)) <= 15, "Known DNS telemetry risk must be <= 15")
    check(has_text(dns.get("explanation_ar")), "DNS noise must have Arabic explanation")

    sxdr = classify_event(load_fixture("suricata_sxdr_http.json"))
    check(sxdr.get("classification") == "critical_signal", "S-XDR HTTP test must be critical_signal")
    check(int(sxdr.get("risk_score", 0)) >= 70, "S-XDR HTTP test risk must be >= 70")
    check(sxdr.get("policy_decision") == "promote", "S-XDR HTTP test must be promoted")
    check(has_text(sxdr.get("explanation_ar")), "S-XDR HTTP test must have Arabic explanation")

    enriched = enrich_legacy_event(load_fixture("wazuh_promiscuous.json"))
    for k in ["classification", "risk_score", "risk_level", "risk_factors", "policy_decision", "explanation_ar"]:
        check(k in enriched, f"enrich_legacy_event must add {k}")

def test_index_file() -> None:
    idx_path = REPO / "core-system" / "data" / "operations_standard_index.json"
    if not idx_path.exists():
        warn("operations_standard_index.json does not exist yet; live auto-refresh may not have run.")
        return

    try:
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
    except Exception as e:
        fail(f"operations_standard_index.json is not valid JSON: {e}")
        return

    groups = idx.get("groups") or []
    events = idx.get("events") or []

    policy_events = [
        e for e in events
        if isinstance(e, dict) and e.get("classification") and e.get("risk_score") is not None
    ]

    policy_samples = []
    for g in groups:
        for s in g.get("samples") or []:
            if isinstance(s, dict) and s.get("classification") and s.get("risk_score") is not None:
                policy_samples.append(s)

    if groups:
        check(any(g.get("risk_score") is not None for g in groups), "At least one group must have risk_score")
        check(any(has_text(g.get("explanation_ar")) for g in groups), "At least one group must have explanation_ar")

    if events:
        check(len(policy_events) > 0, "At least one indexed event must have policy fields")

    if groups:
        check(len(policy_samples) > 0, "At least one indexed sample must have policy fields")

def test_live_api(strict: bool) -> None:
    try:
        health = fetch_json("http://127.0.0.1:8000/health")
        check(isinstance(health, dict), "/health must return JSON object")
    except Exception as e:
        fail(f"/health failed: {e}")
        return

    try:
        alerts = fetch_json("http://127.0.0.1:8000/operations/alerts?include_telemetry=false&limit=50")
    except Exception as e:
        fail(f"/operations/alerts failed: {e}")
        return

    items = alerts.get("items") or alerts.get("groups") or []

    if not items:
        msg = "No alert groups returned. This can be OK if no fresh security events exist."
        if strict:
            fail(msg + " In strict mode, generate test events and wait for auto-refresh.")
        else:
            warn(msg)
        return

    group_policy_count = 0
    sample_policy_count = 0
    full_sample_count = 0

    for g in items:
        if g.get("risk_score") is not None and has_text(g.get("explanation_ar")):
            group_policy_count += 1

        samples = g.get("samples") or g.get("events") or []
        for s in samples:
            if not isinstance(s, dict):
                continue

            has_policy = (
                s.get("classification")
                and s.get("risk_score") is not None
                and s.get("risk_level")
                and s.get("policy_decision")
                and has_text(s.get("explanation_ar"))
            )

            if has_policy:
                sample_policy_count += 1

            has_full = (
                s.get("canonical_event_id")
                and has_policy
                and isinstance(s.get("risk_factors"), list)
            )

            if has_full:
                full_sample_count += 1

    check(group_policy_count > 0, "At least one live group must have risk/explanation policy fields")

    if strict:
        check(sample_policy_count > 0, "At least one live sample must have policy fields")
        check(full_sample_count > 0, "At least one live sample must have canonical_event_id + full policy fields")
    else:
        if sample_policy_count == 0:
            warn("No live sample has policy fields yet.")

def write_report(args: argparse.Namespace, elapsed_ms: int) -> None:
    out = {
        "ok": not failures,
        "strict_live": args.strict_live,
        "elapsed_ms": elapsed_ms,
        "failures": failures,
        "warnings": warnings,
        "generated_at_unix": int(time.time()),
    }
    out_path = REPO / "docs" / "quality" / "phase2_2_last_check.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

def main() -> int:
    parser = argparse.ArgumentParser(description="S-XDR Phase 2.2 quality checks")
    parser.add_argument("--strict-live", action="store_true", help="Fail if live API has no fresh policy/canonical sample")
    args = parser.parse_args()

    started = time.time()

    test_policy_engine()
    test_index_file()
    test_live_api(strict=args.strict_live)

    elapsed_ms = int((time.time() - started) * 1000)
    write_report(args, elapsed_ms)

    print("S-XDR Quality Check")
    print("===================")
    print("elapsed_ms:", elapsed_ms)
    print("warnings:", len(warnings))
    for w in warnings:
        print("WARN:", w)

    print("failures:", len(failures))
    for f in failures:
        print("FAIL:", f)

    if failures:
        print("RESULT: FAIL")
        return 1

    print("RESULT: PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
