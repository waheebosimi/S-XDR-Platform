# S-XDR Architecture

S-XDR brings Wazuh endpoint visibility and Suricata network visibility into a
shared SOC workflow. The system collects alerts from both sources, converts
them into a common event model, connects related evidence, and exposes the
result through investigation, reporting, audit, and governed response
workflows.

## Data flow

```mermaid
flowchart LR
    subgraph Sources[Security sources]
        W[Wazuh API and Indexer]
        S[Suricata eve.json]
    end

    W --> I[Collectors and ingestion]
    S --> I
    I --> N[Canonical events and deduplication]
    N --> P[Classification, risk policy, patterns, and correlation]
    P --> E[Connected host and network evidence]
    E --> C[Cases, incidents, and recommendations]
    C --> O[Search, watchlists, reports, and audit]
    O --> R[Governed response workflows]

    N <--> D[(Redis)]
    C <--> D
    D <--> A[FastAPI Core API]
    A --> U[Next.js SOC dashboard]
```

Wazuh is deployed and managed separately. The S-XDR Compose file defines
Suricata, Redis, a FastAPI service in API-only mode, and a background worker.
The bilingual Next.js dashboard runs as a separate application.

## 1. Collect endpoint and network evidence

The worker reads endpoint alerts and operational context from the configured
Wazuh API and indexer. It also follows Suricata `eve.json` for network alerts
and telemetry. This gives the platform both host and network visibility without
discarding the identity of the original source.

**Main code locations:** `backend/core-system/app/collectors/`,
`backend/core-system/app/api/wazuh_routes.py`, and
`backend/infra/suricata/`.

## 2. Normalize and retain events

Source records are converted into a canonical event model. The processing path
preserves source evidence, normalizes common fields, and deduplicates repeated
records before later analysis. Redis coordinates active state between the
worker and API service, while selected local stores retain operational history.

**Main code locations:** `backend/core-system/app/canonical/`,
`backend/core-system/app/state/`, `backend/core-system/app/history/`, and
`backend/core-system/app/services.py`.

## 3. Classify, assess, and correlate

Policy and detection logic distinguish actionable signals from routine
telemetry, add classification and risk context, identify patterns, enrich
records, and correlate related activity. Cross-source correlation connects
Wazuh host evidence with Suricata network evidence when they refer to the same
security context.

**Main code locations:** `backend/core-system/app/detection/`,
`backend/core-system/app/canonical/`,
`backend/core-system/app/intelligence/`,
`backend/core-system/app/correlation/`, and
`backend/core-system/app/enrichment/`.

## 4. Build cases, incidents, and recommendations

Connected evidence is organized into investigation workflows. Case and
incident processing maintains evidence timelines and lifecycle state, assesses
risk and readiness, and produces recommended next actions for the analyst.

**Main code locations:** `backend/core-system/app/cases/`,
`backend/core-system/app/incident_engine/`, and
`backend/core-system/app/operations/`.

## 5. Expose the SOC workflow

FastAPI routes expose alerts, assets, cases, incidents, search, watchlists,
reports, audit records, users, and response decisions. Session authentication
and role permission dependencies protect the relevant backend and dashboard
workflows. The Next.js application presents these functions through Arabic and
English SOC views and proxies authenticated requests to the Core API.

**Main code locations:** `backend/core-system/app/api/`,
`backend/core-system/app/users/`, `dashboard/app/`, `dashboard/components/`,
and `dashboard/lib/`.

## 6. Report, audit, and govern response

Reports and evidence exports turn case and asset context into reviewable
outputs. Audit records track relevant operator and system actions. Response
workflows record intent, safety level, approval state, execution result, and
rollback information; external execution remains controlled by the local
deployment.

**Main code locations:** `backend/core-system/app/api/reports_routes.py`,
`backend/core-system/app/api/reports_detail_routes.py`,
`backend/core-system/app/api/audit_routes.py`,
`backend/core-system/app/api/response_governance_routes.py`, and
`backend/core-system/app/response/`.

## Deployment and data boundaries

`backend/docker-compose-sxdr.yml` defines the Suricata sensor, Redis, the Core
API, and the background worker. The dashboard uses `SXDR_API_URL` or its
documented fallback values to reach the Core API.

Credentials, user state, downloaded Suricata rules, telemetry, histories,
indexes, generated quality results, and response executor paths belong to the
local deployment and remain outside version control. Active Response crosses
from analysis into host or network control and must remain constrained by
permissions, approvals, target validation, and deployment policy.

See [SECURITY.md](../SECURITY.md) for responsible reporting and deployment
safety guidance.
