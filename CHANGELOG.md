# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/);
versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [1.0.0] — 2026-12-17

First feature-complete release (all 12 modules). Tested in a lab; not validated in production.
See [docs/RELEASE_NOTES_v1.0.0.md](docs/RELEASE_NOTES_v1.0.0.md).

### Added — Phase 09 (Final engineering)

- Deployment guide with TLS, backups, upgrades and a production checklist (docs/DEPLOYMENT.md).
- Test guide for macOS in Nepali (docs/MAC_TEST_GUIDE_NE.md).
- `backend/scripts/benchmark.py`: repeatable ingest and search measurement with synthetic data.
- CI: `bandit` static analysis, `cargo audit`, non-root container check, Git history secret scan.

### Changed — Phase 09

- Production start-up refuses development database and Elasticsearch passwords, a missing
  Redis URL and `*` in CORS origins; the worker runs the same check.
- Ingest sends each request to Elasticsearch as one bulk call (one refresh wait per request):
  about twice the single-source throughput in the lab benchmark.
- `ship` accepts only http and https URLs.
- Frontend adds a Permissions-Policy header.
- Version 1.0.0 for the backend, frontend and agent.

### Added — Phase 08 (Response and Reports)

- Response Workflows: playbooks with notify, comment, assign, create-incident, webhook and
  manual-task steps; manual or automatic (new alerts by minimum severity and rule).
- Approval gates with separation of duties: webhooks always need approval, disruptive manual
  tasks by default, any step on request; nobody can approve their own run.
- Sentinel performs no destructive actions itself. Isolation, blocking and account changes are
  manual tasks that a person completes in the right tool and records in Sentinel.
- Execution log per step, cancel, and rollback of reversible steps (assignments).
- "Run playbook" from the alert drawer and the incident page; overview card for pending work.
- Reports: 11 report types as PDF or CSV with a SHA-256 per file, permission checks per type,
  audited generation and download; daily, weekly and monthly schedules run by the worker.
- Compliance evidence report mapped to ISO/IEC 27001:2022 Annex A for orientation, labelled
  as evidence and not a certification.
- New Python dependencies: `fpdf2`, `fonttools`, `pillow` (PDF rendering, pure Python).

### Changed — Phase 08

- "Not found" error messages use one wording across services.
- All 14 navigation modules are implemented; the "planned" placeholder is no longer shown.

### Added — Phase 07 (MITRE ATT&CK)

- `python -m app.cli attack-import` loads the official Enterprise ATT&CK STIX 2.1 data from
  MITRE's `attack-stix-data` repository (or a local file / standard input), stores its version
  and SHA-256, and keeps revoked and deprecated techniques out of new mappings.
- Built-in rules are mapped to ATT&CK techniques; analysts can change a rule's mapping.
- New alerts record the techniques of the rule that raised them.
- MITRE ATT&CK page: coverage matrix (covered, partial, not covered; platform filter),
  detection gaps, technique search and details, ATT&CK Navigator layer download.
- Incidents: analysts record techniques with a confidence level; included in the report.
- Overview card with coverage and the most frequent techniques in alerts.

### Added — Phase 06 (Incidents and Threat Intelligence)

- Incident Center: incidents with per-organization numbers, classification, severity, assignee,
  status workflow (resolution summary required), linked alerts, immutable notes, timeline.
- Evidence: file upload, event and alert snapshots, SHA-256 at collection, verification,
  download, and a chain-of-custody log; Markdown incident report.
- Threat Intelligence: indicators (IP, domain, URL, hashes) with source, confidence, category,
  expiry and analyst review; list/CSV import; https feeds with SSRF protection, refreshed by
  the worker.
- Built-in rule "Threat intelligence indicator observed" (new `indicator_match` rule type).
- Alert drawer: create an incident from an alert or add it to an open incident.
- Overview cards for incidents and threat intelligence.

### Changed — Phase 06

- Zeek and Suricata DNS names, HTTP hosts and TLS server names are stored lower-case.
- The frontend loads larger pages on demand (smaller first download).
- nginx accepts up to 6 MB only on the evidence upload and indicator import routes.

### Added — Phase 05 (Endpoint and Network Monitoring)

- Rust endpoint agent `gyangmi-agent` (`agent/`): enroll with a one-time token, heartbeat with
  inventory and metrics, log tailing (rotation and truncation aware), file integrity monitoring
  with SHA-256, new-process reporting, on-disk queue with backoff, exits when revoked; systemd unit.
- Endpoint Inventory: enrollment tokens (shown once, hashed), per-endpoint keys, online/offline
  detection, revoke, versioned agent policy, status events.
- Zeek (JSON) and Suricata (eve.json) log types; Network Monitoring page and API.
- Six built-in rules: agent offline, critical file changed, Suricata high and medium alerts,
  Zeek notice, many failed DNS lookups. New built-in rules are offered once to existing
  organizations.
- Overview cards for endpoints and network.
- Request body size limit on every API route.

### Added — Phase 01 (Project Foundation)
- Technical blueprint: specification, system architecture, database design, implementation plan.
- FastAPI backend skeleton with settings, structured errors, request IDs, security headers,
  `/health` and `/ready`.
- PostgreSQL schema and first Alembic migration: organizations, users, roles, permissions,
  role/user associations, user sessions, login history, audit logs.
- Authentication: Argon2id hashing, password policy, account lockout, JWT access tokens bound to
  server-side sessions, rotating refresh tokens with reuse detection, logout, password change.
- TOTP multi-factor authentication (setup, enable, disable, login enforcement).
- RBAC with permission catalogue and built-in Admin, Analyst and Viewer roles.
- Users API: list/search/filter/paginate, create, update, deactivate, role assignment, unlock,
  session listing and revocation; login history and audit log APIs.
- Bootstrap CLI for the first organization and admin.
- 44 automated tests against real PostgreSQL (verified on Linux and macOS); Ruff lint.

### Added — Phase 01b (Frontend foundation)
- React 19 + TypeScript + Vite + Tailwind CSS 4 + TanStack Query application.
- Login with MFA step; in-memory access token with automatic refresh; sign-out.
- Responsive sidebar with all 15 pages; unbuilt modules clearly labelled "Planned for Phase X".
- User Management page (search, filters, pagination, create, roles, deactivate, unlock,
  revoke sessions, login history, audit log) and System Settings (MFA and password).
- Login page remembers the last organization (owner feedback).
- 11 Vitest unit tests and 4 Playwright end-to-end tests against the real backend.
- Frontend Dockerfile (nginx, unprivileged, security headers, `/api` proxy) and Compose service.
- CI jobs for frontend checks and end-to-end tests.

### Added — Phase 04 (Security Overview)
- `GET /api/v1/dashboard/overview` with event, alert, rule, collection and system-health sections;
  each section is included only when the caller may read that data.
- Security Overview page (now the landing page): event and alert trends, change vs previous
  period, open alerts by severity, top rules, source IPs, users and log types, mean time to
  acknowledge and resolve, silent sources, failing rules, worker heartbeat; cards link to
  filtered Log Explorer and Alerts Center views.
- Alerts Center accepts `?severity=` in the URL.
- 10 new backend tests (118 total), 2 new unit tests (13), 1 new end-to-end test (10).

### Added — Phase 03 (Detection Engine and Alerts)
- Migration 0003: detection rules, rule versions, rule executions, suppressions, alerts, alert
  history and notifications.
- Rule format as validated JSON with four types: match, threshold (count or distinct count in a
  sliding window), sequence (ordered steps within a window) and new value (first time seen).
  Fields are checked against the event schema; raw Elasticsearch queries are not accepted.
- Rule versioning with restore, enable/disable, and a dry-run test on past events.
- 11 built-in rules (brute force, password spray, success after failures, privileged group
  change, new user, audit log cleared, suspicious command line, sudo failure, lockout, port
  scan, new source for a user).
- Detection worker (`python -m app.worker`) running every 30 seconds; only one worker is active
  at a time (PostgreSQL advisory lock); a broken rule does not stop the others.
- Alerts with deduplication, risk score, evidence events, timeline, assignment, comments,
  acknowledge/resolve/reopen; false positive and benign require a reason.
- Suppressions (with optional expiry and CIDR match); suppressed alerts are kept and counted.
- In-app notifications, optional e-mail via SMTP, escalation of unacknowledged critical and high
  alerts to administrators.
- Detection Rules page (editor, test panel, versions, runs, suppressions), Alerts Center, and a
  notification bell. JSON structured logging for backend and worker.
- 23 new backend tests (108 total), 2 new browser end-to-end tests (9 total).

### Added — Phase 02 (Security Data Pipeline)
- Elasticsearch 9.3 and Redis 8.2 services; readiness checks for both.
- Log sources with per-source ingest keys (hashed, shown once, rotatable), enable/disable,
  retention days; migration 0002.
- Ingest API (JSON, array or NDJSON) with size limits, per-source rate limit, duplicate
  detection, secret redaction, failure records and a tamper-evident batch hash chain.
- Normalizers to ECS-style fields for Linux auth, Linux syslog, Windows Security (JSON),
  JSON application logs, iptables/nftables firewall and PostgreSQL logs.
- Event search with cursor pagination, event details, statistics; per-organization indices.
- Redis-backed rate limiting for login and ingest.
- `ship` CLI and 38 clearly labelled synthetic sample log lines.
- Security Events overview and Log Explorer (search, sources, ingestion failures) pages.
- MFA setup QR code rendered in the browser (owner feedback).
- 34 new backend tests (78 total), 3 new browser end-to-end tests (7 total).

### Fixed
- Log source list could show an old event count until the page was reloaded.
- Removed the unused `memlock` ulimit from Compose (fails on some Docker hosts).
- Nested `<label>` elements in the role picker (found by the end-to-end test).
- Test warnings: switched test client dependency to httpx2; set Alembic `path_separator`.
- Dockerfile, Docker Compose (PostgreSQL + backend), GitHub Actions CI.
