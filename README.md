# S-XDR

S-XDR is a functional integrated security platform for portfolio demonstration
and authorized lab deployment. It brings Wazuh endpoint visibility and
Suricata network visibility into one SOC workflow, giving analysts a connected
view of activity that would otherwise remain split across host and network
tools.

The platform moves from raw alerts to normalized events, classified signals,
connected evidence, correlation, security cases, risk assessment, and
recommended next actions. The same workflow supports investigation, reporting,
auditing, and governed response through a bilingual operational dashboard.

**Release:** v0.1.0 — Functional portfolio and lab deployment baseline.

[العربية](README_AR.md) | [Architecture](docs/ARCHITECTURE.md) |
[Security](SECURITY.md) | [Roadmap](ROADMAP.md)

## Implemented capabilities

- Wazuh manager, API, and indexer integration for endpoint alerts, agents,
  inventory, and operational context.
- Suricata `eve.json` ingestion for network alerts and telemetry.
- Canonical event normalization, deduplication, classification, risk policy,
  pattern detection, and cross-source correlation.
- Cases and incidents with evidence timelines, lifecycle state, risk scoring,
  readiness, and recommended next actions.
- Governed response decisions, approval and audit workflows, dry-run
  playbooks, and explicitly controlled Active Response paths.
- Watchlists, operational search, reports, evidence export, and audit history.
- Session authentication, user management, role-based permissions, and
  protected dashboard routes.
- Arabic and English SOC dashboard views for alerts, assets, cases, incidents,
  intelligence, response, reports, audit, and system status.

## Architecture and data flow

```mermaid
flowchart LR
    W[Wazuh endpoint alerts] --> I[Collection and ingestion]
    S[Suricata network alerts and telemetry] --> I
    I --> N[Normalized events]
    N --> C[Classification, patterns, and correlation]
    C --> K[Connected evidence, cases, and incidents]
    K --> R[Risk assessment and recommendations]
    R --> O[Reporting, audit, search, and watchlists]
    O --> G[Governed response]
    N <--> D[(Redis active state)]
    K --> A[FastAPI]
    A --> U[Next.js SOC dashboard]
```

Wazuh is an external integration and is not provisioned by the S-XDR Compose
file. Suricata, Redis, the FastAPI core service, and the background worker are
defined in `backend/docker-compose-sxdr.yml`. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component boundaries and data
flow.

## Repository structure

```text
.
├── backend/
│   ├── core-system/          # FastAPI API, worker, engines, stores, and checks
│   ├── data/                 # Local Suricata mount points and rule metadata
│   ├── infra/suricata/       # Suricata configuration
│   ├── docs/                 # Engineering and lab notes
│   ├── docker-compose-sxdr.yml
│   └── sxdrctl.sh            # Backend lifecycle and health helper
├── dashboard/                # Next.js and TypeScript SOC dashboard
└── docs/ARCHITECTURE.md      # Public architecture overview
```

Runtime state, telemetry, secrets, caches, and downloaded third-party rule
bundles are excluded from version control.

## Prerequisites

- A Linux lab host with Docker Engine and the Docker Compose plugin.
- A network interface that Suricata is authorized to monitor.
- A reachable Wazuh manager/API and Wazuh indexer/OpenSearch deployment.
- A Suricata rules bundle obtained from an appropriately licensed provider;
  see [backend/data/suricata-rules/README.md](backend/data/suricata-rules/README.md).
- Node.js and npm compatible with the committed dashboard lockfile when running
  the dashboard outside Docker.

Use only systems and network traffic you own or are explicitly authorized to
monitor.

## Safe configuration

Create local configuration from the committed templates:

```bash
cp backend/.env.example backend/.env
cp dashboard/.env.example dashboard/.env.local
```

Replace every credential placeholder in `backend/.env`, select the correct
`NETWORK_INTERFACE`, and set the Wazuh and indexer endpoints for the lab. Keep
both local environment files uncommitted. Review firewall executor mounts and
response settings before startup; real response actions should be enabled only
after target validation, permission review, and controlled lab testing.

The dashboard template points to `http://localhost:8000`. Change its API URL
only when the core service is intentionally exposed at another address.

## Start and verify

From the repository root, validate and start the backend services:

```bash
cd backend
docker compose -f docker-compose-sxdr.yml config
docker compose -f docker-compose-sxdr.yml up -d
./sxdrctl.sh wait
./sxdrctl.sh status
```

The core health endpoint is available at `http://127.0.0.1:8000/health`. Review
service logs with:

```bash
cd backend
docker compose -f docker-compose-sxdr.yml logs -f core-system
```

Build and start the dashboard in a separate shell:

```bash
cd dashboard
npm ci
npm run build
npm run start
```

Open `http://127.0.0.1:3000/ar` for Arabic or
`http://127.0.0.1:3000/en` for English. Authentication uses the configured
backend user and role store; do not publish local credentials or runtime user
data.

For a live quality check after the API is running, the repository includes:

```bash
python3 backend/core-system/tests/quality_check.py
```

This check writes a local generated result under `backend/docs/quality/`; that
result is intentionally ignored.

## Operational Evidence

The screenshots and generated report below contain approved demonstration data
from an authorized lab environment.

### System health

Live status for the Core API, worker, Redis, Wazuh, Suricata, and operational
index freshness.

![S-XDR Arabic system health view](docs/screenshots/system-health-ar.png)

### Alerts explorer

Unified Wazuh and Suricata alert groups with source, classification, risk, and
evidence context.

![S-XDR Arabic alerts explorer](docs/screenshots/alerts-explorer-ar.png)

### Case overview

A hybrid security case combining endpoint and network evidence, risk,
readiness, linkage reasons, and response state.

![S-XDR Arabic hybrid case overview](docs/screenshots/case-overview-ar.png)

### Case response plan

Recommended case actions with safety, readiness, approval, and execution
status.

![S-XDR Arabic case response plan](docs/screenshots/case-response-plan-ar.png)

[View the complete screenshot gallery](docs/screenshots/README.md) or open the
[generated Arabic hybrid security case report](docs/samples/sxdr-hybrid-case-report-ar.pdf).

## Technology stack

- Python 3.11, FastAPI, Uvicorn, Pydantic, and Redis
- Next.js 14, React 18, TypeScript, Tailwind CSS, Recharts, and Lucide icons
- Wazuh, Wazuh Indexer/OpenSearch, and Suricata
- Docker and Docker Compose

## Release status

v0.1.0 is the functional public portfolio and authorized lab baseline. It is
not a claim of production certification or enterprise production readiness.
Future work is organized in [ROADMAP.md](ROADMAP.md), and responsible security
reporting guidance is in [SECURITY.md](SECURITY.md).
