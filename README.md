# Gyangmi Sentinel

**An open-source, modular, Python and Rust based Security Information and Event Management
(SIEM) and security monitoring platform.**

> Status: **v1.0.0 — feature complete (all 12 modules).** Authentication with MFA and
> role-based access control, log ingestion and normalization (eight log types including Zeek and
> Suricata), event search, versioned detection rules, alert triage, the Security Overview, a Rust
> endpoint agent, network monitoring, incidents with hashed evidence, threat intelligence, MITRE
> ATT&CK coverage, approval-gated response playbooks, and PDF/CSV reports. Tested in a lab;
> **not validated in production** (no independent security assessment or load test yet). See
> [Release notes](docs/RELEASE_NOTES_v1.0.0.md), [Deployment guide](docs/DEPLOYMENT.md) and
> [Known limitations](docs/KNOWN_LIMITATIONS.md).

## What it does

Collects security logs from systems you own or are authorized to monitor, normalizes them
into one schema, detects suspicious activity with versioned rules, raises and manages alerts
and incidents, enriches with threat intelligence and MITRE ATT&CK, runs analyst-approved
response playbooks, and produces reports and audit evidence.

| # | Module | Status |
|---|---|---|
| 01 | Security Dashboard | **Implemented** (trends, alert queue health, rule and collection health, system health) |
| 02 | Log Management | **Implemented** (ingest API, 8 log types, agent collection, Log Explorer, Security Events) |
| 03 | Threat Detection Engine | **Implemented** (5 rule types, 18 built-in rules, dry-run testing, versions) |
| 04 | Alert Management | **Implemented** (dedup, triage, suppressions, notifications, escalation) |
| 05 | Network Monitoring (Zeek, Suricata) | **Implemented** (Zeek and Suricata JSON, traffic, DNS, TLS, IDS views, network rules) |
| 06 | Endpoint Monitoring (Rust agent) | **Implemented** (enrollment, inventory, health, logs, file integrity, processes, revoke) |
| 07 | Incident Management | Implemented (Phase 06) |
| 08 | Threat Intelligence | Implemented (Phase 06) |
| 09 | User and Access Management | **Implemented** (API + UI) |
| 10 | MITRE ATT&CK Mapping | Implemented (Phase 07) |
| 11 | Automated Response | Implemented (Phase 08) |
| 12 | Reports and Compliance | Implemented (Phase 08) |

## Architecture

```
Data sources → Collectors (Fluent Bit or `ship` CLI now, Rust agent in Phase 05) → Ingestion API → Validation & normalization
→ Elasticsearch (events) + PostgreSQL (business records) → Detection engine → Alerts
→ Incidents → Analyst-approved response → React dashboard → Reports & audit
```

Details: [System architecture](docs/SYSTEM_ARCHITECTURE.md) ·
[Database design](docs/DATABASE_DESIGN.md) · [Specification](docs/PROJECT_SPECIFICATION.md) ·
[Implementation plan](docs/IMPLEMENTATION_PLAN.md)

## Tech stack

Python 3.13 · FastAPI · Pydantic · SQLAlchemy 2 · Alembic · PostgreSQL 16 · Argon2id · JWT ·
TOTP MFA · React 19 · TypeScript · Vite · Tailwind CSS 4 · TanStack Query · Vitest · Playwright ·
Elasticsearch 9 · Redis 8 · Docker Compose · GitHub Actions. Rust agent; Zeek and Suricata integration.

## Screenshots

**Security Overview** (synthetic sample data)

![Security overview](docs/screenshots/security-overview.png)

| Security Events (synthetic sample data) | Log Explorer |
|---|---|
| ![Security events](docs/screenshots/security-events.png) | ![Log explorer](docs/screenshots/log-explorer-search.png) |
| **Alerts Center** | **Detection Rules** |
| ![Alert details](docs/screenshots/alert-details.png) | ![Detection rules](docs/screenshots/detection-rules.png) |
| **Endpoint Inventory** | **Network Monitoring** (synthetic sample data) |
| ![Endpoint details](docs/screenshots/endpoint-details.png) | ![Network monitoring](docs/screenshots/network-monitoring.png) |
| **Incident Center** | **Incident with evidence and custody** |
| ![Incident center](docs/screenshots/incident-center.png) | ![Incident details](docs/screenshots/incident-details.png) |
| **Threat Intelligence** | **Threat feeds** |
| ![Threat intelligence](docs/screenshots/threat-intelligence.png) | ![Threat feeds](docs/screenshots/threat-feeds.png) |
| **MITRE ATT&CK coverage** | **Technique details with mapped rules** |
| ![MITRE ATT&CK coverage](docs/screenshots/mitre-coverage.png) | ![Technique details](docs/screenshots/mitre-technique.png) |
| **Detection gaps** | **Techniques recorded on an incident** |
| ![Detection gaps](docs/screenshots/mitre-gaps.png) | ![Incident techniques](docs/screenshots/incident-attack.png) |
| **Login** | **User management** |
| ![Response runs](docs/screenshots/response-runs.png) | ![Playbook run with approval](docs/screenshots/response-run-details.png) |
| ![Playbook editor](docs/screenshots/response-playbook-editor.png) | ![Reports](docs/screenshots/reports.png) |
| ![Login](docs/screenshots/login.png) | ![User management](docs/screenshots/user-management.png) |

## Quick start (Docker)

```bash
git clone https://github.com/Mrgyangmi/gyangmi-sentinel.git
cd gyangmi-sentinel
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD (and the same value inside SENTINEL_DATABASE_URL),
# ELASTIC_PASSWORD (and the same value in SENTINEL_ELASTICSEARCH_PASSWORD),
# and SENTINEL_SECRET_KEY (python3 -c "import secrets; print(secrets.token_urlsafe(48))")
docker compose up -d --build
docker compose exec backend python -m app.cli bootstrap \
  --org-name "My Lab" --org-slug my-lab --email admin@example.com --name "Admin"
```

Open the app at <http://localhost:8080> and the API docs at <http://localhost:8000/docs>. Full beginner guide:
[Getting started](docs/GETTING_STARTED.md).

## Try it in GitHub Codespaces

Run the full lab stack in your browser, no local Docker needed: **Code → Codespaces → New with
options…**, pick the 2-core (8 GB) machine, then open forwarded port 8080. The setup creates a lab
`.env`, loads MITRE ATT&CK and a demo admin (organization `demo`,
`admin@demo.gyangmi.example.com` / `Demo!Sentinel-2026`, lab use only). Step-by-step guide in
romanized Nepali: [docs/CODESPACES_DEMO_NE.md](docs/CODESPACES_DEMO_NE.md). Stop the codespace when
you are done to save free hours.

## Local development and tests

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
export SENTINEL_TEST_DATABASE_URL=postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel_test
ruff check . && ruff format --check .
pytest
```

Frontend:

```bash
cd frontend
npm install
npm run lint && npm run typecheck && npm test
npm run dev            # http://localhost:5173 (proxies /api to the backend on :8000)
```

Backend tests run against a real PostgreSQL database; end-to-end tests drive a real browser
against the real backend (`npm run test:e2e`, see the getting-started guide). Results: [Test results](docs/TEST_RESULTS.md).

## Responsible use

Only monitor systems and networks you own or have written permission to monitor.
Detections and ATT&CK mappings are indicators, not proof of an attack. Compliance evidence
produced by this tool is not a certification. See [SECURITY.md](SECURITY.md).

## Documentation

- [Getting started](docs/GETTING_STARTED.md) · [Mac test guide (Nepali)](docs/MAC_TEST_GUIDE_NE.md) · [API](docs/API.md)
- [Deployment guide and production checklist](docs/DEPLOYMENT.md) · [Release notes v1.0.0](docs/RELEASE_NOTES_v1.0.0.md)
- [Development progress](docs/DEVELOPMENT_PROGRESS.md) · [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE)
