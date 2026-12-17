# Gyangmi Sentinel — Implementation Plan

Planning assumption: one developer, 3–4 hours per day, learning while building.
Estimates are in working days of ~3.5 hours. Each phase ends with a pull request
whose tests have been executed and recorded in `TEST_RESULTS.md`.

## Phase overview

| Phase | Name | Modules | Est. days | Exit criteria |
|---|---|---|---|---|
| 01 | Project Foundation | 09 (+ repo, docs, CI) | 10 | Login with MFA, RBAC enforced, users CRUD, audit, migrations, CI green, login + users UI |
| 02 | Security Data Pipeline | 02 | 15 | Collector (`ship` CLI / Fluent Bit) → ingest API → Elasticsearch with validation, dedup, failures table, log explorer UI — **Done** |
| 03 | Detection and Alerts | 03, 04 | 20 | Rule engine with versioning and tests; alert lifecycle; email + in-app notifications — **Done** |
| 04 | Main Dashboard | 01 | 7 | All dashboard widgets from real queries — **Done** |
| 05 | Infrastructure Monitoring | 06, 05 | 25 | Rust agent enrollment on Linux; Zeek/Suricata ingest from lab PCAP; Windows after Linux tested — **Done** (Linux; Windows later) |
| 06 | Investigation | 07, 08 | 18 | Incident timeline, notes, evidence; TI feeds with confidence and expiry — **Done** |
| 07 | Security Intelligence | 10 | 8 | Official ATT&CK STIX import, mapping, coverage and gap reports — **Done** |
| 08 | Response and Reporting | 11, 12 | 18 | Approval-gated playbooks; PDF/CSV reports from real records — **Done** |
| 09 | Final Engineering | all | 12 | Integration, performance, security tests; Docker; CI/CD; docs; v1.0.0 tag — **Done** (tag after the owner's Mac test) |

Total ≈ 133 working days (≈ 6–7 months at the stated pace). This is an estimate, not a promise.

## Phase 01 — Project Foundation (detailed)

Split into small, reviewable steps.

| Step | Deliverable | Status |
|---|---|---|
| 01.1 | Repository skeleton, licence, security/contributing docs, `.gitignore`, `.env.example` | Done |
| 01.2 | Technical blueprint (`docs/*.md`) | Done |
| 01.3 | Backend skeleton: settings, DB session, health/readiness, error handling, security headers | Done |
| 01.4 | Models + first Alembic migration (organizations, users, roles, permissions, sessions, login history, audit) | Done |
| 01.5 | Auth: Argon2id, password policy, JWT + rotating refresh sessions, lockout, rate limit, logout | Done |
| 01.6 | MFA (TOTP) setup / enable / disable | Done |
| 01.7 | RBAC: permission catalogue, built-in roles, `require_permission`, tenant scoping | Done |
| 01.8 | Users API (list/filter/paginate, create, update, deactivate, role assignment, session revoke), login history, audit API | Done |
| 01.9 | Bootstrap CLI (`python -m app.cli bootstrap`) to create the first organization and admin | Done |
| 01.10 | Tests against real PostgreSQL; ruff lint | Done |
| 01.11 | Dockerfile + `docker-compose.yml` (postgres + backend) + GitHub Actions CI | Done (CI runs on first push) |
| 01.12 | Frontend scaffold: React + TS + Vite + Tailwind, login (with MFA), app shell with sidebar, users page, settings (MFA, password), unit + E2E tests | Done |

## Phase 02 — Security Data Pipeline (done)

1. Choose and pin Elasticsearch version; add `elasticsearch` and `redis` services to Compose.
2. `log_sources`, `security_events_metadata`, `ingestion_failures` migration (retention is a column on `log_sources`).
3. Ingest API with per-source API keys (agents come in Phase 05), NDJSON batches, size limits.
4. Normalizers: Linux auth/syslog, Windows Security (4624/4625/4672/4688), JSON app logs,
   firewall (iptables/nftables), PostgreSQL logs. Each normalizer has fixture-based unit tests.
5. Idempotent bulk indexing with retries; index templates and ILM-style retention.
6. Search API with filters, time range, pagination (`search_after`).
7. Log integrity: SHA-256 of raw lines, per-batch digest chain stored in PostgreSQL.
8. Collector: `ship` CLI for lab files. Filebeat has no plain HTTP output, so Fluent Bit (`http`
   output, `json_lines`, header `X-Sentinel-Source-Key`) is the documented option; the Rust
   agent replaces both in Phase 05.
9. Log Explorer and Security Events pages.

## Phase 03 — Detection and Alerts (done)

1. Migration 0003: rules, versions, executions, suppressions, alerts, alert history, notifications.
2. Rule format as validated JSON (match, threshold, sequence, new value); fields checked against
   the event schema; no raw query DSL from users.
3. Detection worker (every 30 s, advisory lock, per-rule checkpoint on `event.ingested`).
4. Built-in rules tested against the synthetic samples.
5. Alert deduplication, risk score, triage actions, suppressions, notifications, escalation.
6. Detection Rules and Alerts Center pages with dry-run testing.

## Phase 05 — Endpoint and Network Monitoring (done)

1. Migration 0004: enrollment tokens, endpoints, agent policies; source types zeek, suricata, agent.
2. Agent API (enroll, heartbeat, events) with per-endpoint keys; the server pins the host identity.
3. Offline detection and status events in the worker; revoke; versioned policy.
4. Zeek and Suricata JSON normalizers; network overview API; six new built-in rules.
5. Rust agent (Linux first): log tailing, file integrity, processes, disk queue, systemd unit.
6. UI: Endpoint Inventory, Network Monitoring, overview cards. Windows agent support is deferred.

## Phase 08 — Response and Reports (done)

1. Migration 0007: playbooks, executions, step runs, reports, report schedules.
2. Response engine: six actions, approval gates, separation of duties, manual tasks, rollback,
   automatic trigger on new alerts in the worker; no destructive actions.
3. Reports: 11 types, CSV and PDF with SHA-256, per-type permissions, schedules in the worker,
   compliance evidence labelled as not a certification.
4. UI: Response Workflows, Run playbook on alerts and incidents, Reports; overview card.

## Phase 09 — Final Engineering (done)

1. Security review and hardening; dependency, static and secret scans in CI.
2. Ingest performance fix and a benchmark script.
3. Deployment guide, production checklist, release notes, version 1.0.0.
4. Consolidated test guide for the owner's Mac (Nepali).

## Working rhythm (per day)

1. Read `DEVELOPMENT_PROGRESS.md` "Next task".
2. Pull latest `main`, create a branch `phase-XX/<short-topic>`.
3. Implement one small step with its tests.
4. Run `ruff check` and `pytest`; record results.
5. Commit with a meaningful message; push; open or update the PR.
6. Update `DEVELOPMENT_PROGRESS.md`.
