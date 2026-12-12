# Gyangmi Sentinel — Project Specification

| Field | Value |
|---|---|
| Product | Gyangmi Sentinel |
| Type | Open-source, modular SIEM and security monitoring platform |
| Version | 0.1.0 (Phase 01 — Project Foundation) |
| Status | In development. Not production ready. |
| Last updated | 2026-12-12 |

## 1. Purpose

Gyangmi Sentinel collects security telemetry from systems the operator owns or is
authorized to monitor, normalizes it into one event schema, detects suspicious
activity with configurable rules, and supports analysts through alerting, incident
management, threat intelligence, MITRE ATT&CK mapping, analyst-approved response, and
reporting.

## 2. Scope and principles

1. **Authorized monitoring only.** The platform monitors only systems and networks that
   the operator owns or has written permission to monitor. Agents require explicit
   enrollment; network sensors start with lab-generated or authorized PCAP data.
2. **Real data paths.** Every dashboard number, chart, and report is computed from stored
   records. Development fixtures and simulated events are labelled as such
   (`event.dataset_origin = "synthetic"`).
3. **Separation of stores.** High-volume security events live in Elasticsearch.
   Business records (users, alerts, incidents, rules, audit) live in PostgreSQL.
4. **Tenant isolation from day one.** Every business table carries `organization_id`;
   every query is scoped by the caller's organization.
5. **Backend-enforced authorization.** The UI hides actions a user cannot perform, but the
   API is the authority and rejects them.
6. **Human in the loop.** Disruptive response actions (for example host isolation) require
   explicit analyst approval and are fully audited. No destructive actions are implemented.
7. **Honest status.** Detections and ATT&CK mappings are indicators, not proof. Compliance
   evidence is not certification. Test results are recorded only after real execution.

## 3. Users and roles

| Role | Description | Typical permissions |
|---|---|---|
| Admin | Manages the organization, users, roles, settings, integrations | All permissions |
| Analyst | Investigates events, triages alerts, manages incidents, requests responses | Read all security data; write alerts, incidents, rules (draft), response requests |
| Viewer | Read-only access to dashboards, events, alerts, incidents, reports | Read-only |

Roles are data, not code: permissions are rows in `permissions` linked through
`role_permissions`, so custom roles can be added later without code changes.

## 4. Functional modules

Each module ships with backend logic, API endpoints, database operations, validation,
permissions, frontend pages, tests, and documentation.

| # | Module | Phase | Key capabilities |
|---|---|---|---|
| 01 | Security Dashboard | 04 | Event totals, alert severities, endpoint online/offline, trends, recent events/incidents, rule health, collection status, network overview, system health |
| 02 | Log Management | 02 | Linux, Windows, auth, app, DB, firewall logs; JSON parsing; normalization (ECS-aligned); UTC timestamps; search; retention/archiving; integrity hashing |
| 03 | Threat Detection Engine | 03 | Rule engine (threshold, match, sequence/time-window), failed-login bursts, suspicious IP, unusual access, privilege escalation, unexpected process, FIM, malware IOC, risk scoring, false-positive handling, rule testing and versioning |
| 04 | Alert Management | 03 | Severity, assignment, acknowledge, resolve, grouping/dedup, suppression, escalation, history, email and in-app notifications, investigation links |
| 05 | Network Monitoring | 05 | Connections, DNS, firewall, Zeek, Suricata, protocol distribution, traffic analytics, IOC matching |
| 06 | Endpoint Monitoring | 05 | Secure enrollment, inventory, health, process metadata, FIM, agent versions, offline alerts (Linux first, then Windows); Rust agent |
| 07 | Incident Management | 06 | Create, classify, assign, timeline, notes, evidence (hashed), alert linking, status, closure, reports |
| 08 | Threat Intelligence | 06 | IP/domain/hash indicators, feeds, source tracking, confidence, expiry, scheduled updates, FP review |
| 09 | User and Access Management | 01 | Admin/Analyst/Viewer, RBAC, fine-grained permissions, Argon2id hashing, TOTP MFA, sessions, login history, password policy, audit, revocation |
| 10 | MITRE ATT&CK Mapping | 07 | Official STIX data import, tactics/techniques/sub-techniques, rule/alert/incident mapping, coverage and gap analysis, version tracking |
| 11 | Automated Response | 08 | Playbooks, notifications, ticket creation, assignment automation, analyst approval, execution logs, failure handling, rollback, audit |
| 12 | Reports and Compliance | 08 | Daily/weekly/monthly, incident, user activity, endpoint, TI, MITRE, audit, retention reports; PDF/CSV; compliance evidence (not certification) |

## 5. Non-functional requirements

| Area | Requirement (MVP target) |
|---|---|
| Ingestion throughput | ≥ 500 events/second on a single 4 vCPU / 16 GB node |
| Ingestion latency | p95 < 5 s from receipt to searchable |
| Alert latency | p95 < 60 s from event receipt to alert |
| API latency | p95 < 300 ms for paginated list endpoints |
| Availability | Health and readiness endpoints for every service |
| Durability | Retry with backoff; failed events recorded in a dead-letter store; no silent drops |
| Idempotency | Events carry a deterministic `event.id`; duplicates are discarded |
| Time | All timestamps stored in UTC (ISO 8601 / `timestamptz`) |
| Security | OWASP ASVS L2-oriented controls (see §7) |
| Portability | `docker compose up` from a clean Linux machine reproduces the stack |

These are targets. Measured values are recorded in `TEST_RESULTS.md` only after a real run.

## 6. Technology stack (pinned for Phase 01)

| Layer | Technology | Version tested |
|---|---|---|
| Language | Python | 3.13 (CI, Docker), 3.14 (owner Mac) |
| API | FastAPI | 0.168.0 |
| Validation | Pydantic / pydantic-settings | 2.14.4 / 2.16.4 |
| ORM / migrations | SQLAlchemy / Alembic | 2.1.10 / 1.20.1 |
| DB driver | psycopg (v3, binary) | 3.3.10 |
| Password hashing | pwdlib + argon2-cffi (Argon2id) | 0.4.2 / 25.1.0 |
| Tokens | PyJWT | 2.15.1 |
| MFA | pyotp (RFC 6238 TOTP) | 2.12.5 |
| Database | PostgreSQL | 16 (16.15 Linux, 16.16 macOS Homebrew) |
| Tests / lint | pytest / httpx2 / ruff | 9.2.0 / 2.18.1 / 0.17.7 |
| Frontend | React + TypeScript + Vite + Tailwind CSS + TanStack Query | pinned in `frontend/package.json` (Phase 01b) |
| Event store | Elasticsearch | 8.x / 9.x — chosen and pinned in Phase 02 after compatibility check |
| Cache / queue | Redis | 7.x — introduced in Phase 02 when workers are added |
| Collectors | Fluent Bit (HTTP output) or the `ship` CLI in Phase 02; Rust agent, Zeek, Suricata in Phase 05 | Filebeat dropped: it cannot send to an HTTP API |
| Agent | Rust (stable) | 1.97 toolchain available; pinned in Phase 05 |
| Deployment | Docker, Docker Compose, GitHub Actions | — |

Versions are only added to this table when they are actually installed and tested.

## 7. Security requirements

- Argon2id password hashing; no plaintext or reversible password storage.
- Password policy: minimum 12 characters, upper, lower, digit, symbol; not equal to email.
- Account lockout after 5 failed logins within 15 minutes (temporary, 15 minutes).
- TOTP multi-factor authentication; MFA secrets never returned after enrollment.
- Short-lived JWT access tokens (15 min) + opaque refresh tokens stored only as SHA-256
  hashes in `user_sessions`; rotation on every refresh; server-side revocation.
- Every protected endpoint declares a required permission; tenant scoping on every query.
- Parameterized queries only (SQLAlchemy); strict Pydantic input schemas (`extra="forbid"`).
- Security headers (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy).
- Rate limiting on authentication endpoints.
- Audit log for every security-relevant action (login, logout, user and role changes, MFA changes).
- Secrets via environment variables; `.env` is git-ignored; `.env.example` holds placeholders.
- TLS terminated at a reverse proxy in deployment.
- Agent authentication with one-time enrollment tokens and per-agent credentials (Phase 05).
- Sensitive data redaction in logs and events (passwords, tokens, secrets).
- Dependency scanning in CI (pip-audit, npm audit, cargo audit as each stack lands).

## 8. Out of scope for v1.0

- Offensive or destructive actions (no exploitation, no file deletion, no unapproved isolation).
- Monitoring of systems the operator is not authorized to monitor.
- Formal compliance certification.
- Horizontal autoscaling and multi-region deployment (the design permits it later).

## 9. Acceptance for v1.0

All 12 modules reachable from one UI, backed by real APIs and stores; full test suite run
in CI; documented install from a clean machine; measured performance figures recorded;
known limitations listed honestly.
