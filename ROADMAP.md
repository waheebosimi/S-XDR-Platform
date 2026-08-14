# S-XDR Roadmap

The current release is **v0.1.0 — Functional portfolio and lab deployment baseline.**
The roadmap preserves the integrated platform while strengthening its
engineering and deployment model.

## Security hardening

- Strengthen secret lifecycle, session security, transport verification, and
  secure deployment defaults.
- Expand authorization, input validation, protected-target checks, and security
  regression coverage.
- Formalize dependency, image, and third-party rule provenance review.

## Response control consolidation

- Consolidate response execution behind one policy and approval boundary.
- Standardize dry-run, explicit opt-in, audit evidence, rollback, and failure
  handling across response integrations.
- Improve operator visibility into response readiness and execution state.

## Platform consolidation

- Reduce overlapping internal paths while preserving stable API and dashboard
  workflows.
- Clarify ownership of canonical events, operational indexes, cases, incidents,
  and response records.
- Establish consistent persistence and retention boundaries for runtime data.

## Configuration standardization

- Define one documented configuration contract across Compose, the Core API,
  workers, integrations, and the dashboard.
- Validate required settings at startup with actionable diagnostics.
- Provide repeatable profiles for portfolio demonstration and authorized labs.

## Quality engineering and automated validation

- Expand deterministic unit, integration, contract, and end-to-end coverage.
- Add reproducible validation for Wazuh and Suricata ingestion, canonicalization,
  correlation, case workflows, permissions, and governed response.
- Automate documentation checks, configuration validation, secret scanning, and
  release verification.

Roadmap items do not represent a production certification commitment or a fixed
delivery schedule.
