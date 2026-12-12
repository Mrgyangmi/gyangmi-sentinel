# Development Progress

Last updated: 2026-12-12

## Phase 01 — Project Foundation (done)

| Step | Status |
|---|---|
| Blueprint docs (spec, architecture, database, plan) | Done |
| Repository files (README, LICENSE, SECURITY, CONTRIBUTING, CHANGELOG, .gitignore, .env.example) | Done |
| Backend skeleton, config, errors, security headers, health/ready | Done |
| Database models + Alembic migration 0001 | Done |
| Authentication, lockout, rate limit, sessions, refresh rotation | Done |
| TOTP MFA | Done |
| RBAC + tenant isolation | Done |
| Users / roles / sessions / login history / audit APIs | Done |
| Bootstrap CLI | Done |
| Tests (44) + lint + dependency audit | Done (see TEST_RESULTS.md) |
| Dockerfile, Compose, GitHub Actions | Done (CI not yet run: repo not pushed) |
| Owner tests on Mac | Done: 44 passed; full Docker stack + UI login verified by owner |
| Push to GitHub | Waiting on owner |
| Frontend: login (with MFA), app shell (15 pages), user management, settings | Done (10 unit + 4 E2E tests) |

## Phase 02 — Security Data Pipeline (done)

| Step | Status |
|---|---|
| Elasticsearch 9.3.3 + Redis 8.2 in Compose; `/ready` checks both | Done |
| Migration 0002: `log_sources`, `security_events_metadata`, `ingestion_failures`, source permissions | Done (upgrade/downgrade tested) |
| Ingest API with per-source keys, size limits, rate limit, duplicate detection | Done |
| Normalizers: Linux auth, Linux syslog, Windows Security (JSON), JSON app logs, iptables/nftables firewall, PostgreSQL | Done |
| Redaction of secrets, batch hash chain + integrity check, retention per source | Done |
| Ingestion failures kept with reason (never silently dropped) | Done |
| Event search (cursor pagination), event detail, statistics | Done |
| Redis-backed rate limiting (falls back to memory if Redis is down) | Done |
| `ship` CLI and synthetic sample logs (38 events) | Done |
| UI: Security Events overview, Log Explorer (search, sources, failures) | Done |
| MFA setup QR code (owner feedback) | Done |
| Tests: 78 backend, 11 unit, 7 browser end-to-end | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | Done: 5 services healthy, MFA on, `ship` accepted=14 |

## Phase 03 — Detection Engine and Alerts (done)

| Step | Status |
|---|---|
| Migration 0003: rules, rule versions, executions, suppressions, alerts, alert history, notifications | Done (upgrade/downgrade/upgrade tested, `alembic check` clean) |
| Rule format: validated JSON (match, threshold, sequence, new value), no raw query DSL | Done |
| Rule versioning, restore, enable/disable, test on past events (dry run) | Done |
| 11 built-in rules, seeded once per organization | Done |
| Detection worker (`python -m app.worker`, every 30 s, one active worker via advisory lock) | Done |
| Alert deduplication, risk score, evidence links, timeline | Done |
| Triage: acknowledge, assign, comment, resolve (reason required for false positive/benign), reopen | Done |
| Suppressions (with expiry; suppressed alerts are kept and counted) | Done |
| In-app notifications, optional e-mail (SMTP), escalation of unacknowledged critical/high alerts | Done |
| UI: Detection Rules (editor, test panel, versions, runs, suppressions), Alerts Center, notification bell | Done |
| Tests: 108 backend, 11 unit, 9 browser end-to-end | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | In the consolidated test guide at the end of Phase 09 |

## Phase 04 — Security Overview (done)

| Step | Status |
|---|---|
| `GET /api/v1/dashboard/overview?range=24h|7d|30d`: events, alerts, rules, collection, system health | Done |
| Sections included only when the caller may read their data (checked on the server) | Done |
| Event trend with change vs previous period; alert trend; open alerts by severity; top rules, IPs, users, log types | Done |
| Mean time to acknowledge / resolve; oldest open alert; silent sources; failing rules; worker heartbeat | Done |
| Overview page is the landing page; every card links to the filtered Log Explorer or Alerts Center | Done |
| Tests: 118 backend, 13 unit, 10 browser end-to-end | Done (see TEST_RESULTS.md) |
| Endpoint and network cards | Done in Phase 05; incident cards follow Phase 06 |

## Phase 05 — Endpoint and Network Monitoring (done)

| Step | Status |
|---|---|
| Migration 0004: `agent_enrollment_tokens`, `endpoints`, `agent_policies`; source types zeek, suricata, agent | Done (upgrade/downgrade/upgrade tested, `alembic check` clean) |
| One-time enrollment tokens (hashed, expiry, max uses, revoke); per-endpoint agent keys (hashed) | Done |
| Agent API: enroll, heartbeat (inventory, metrics, policy), events (log lines, file integrity, processes) | Done |
| Host identity pinned by the server; agents cannot send status events or use another endpoint's identity | Done |
| Offline detection in the worker, online/offline/enrolled/revoked status events, revoke | Done |
| Versioned agent policy per organization (log files, watched paths, intervals) | Done |
| Zeek (conn, dns, http, ssl, notice) and Suricata eve.json (alert, dns, http, tls, flow) normalizers | Done |
| Network overview API (traffic, top talkers, ports, DNS, TLS, IDS signatures) | Done |
| 6 new built-in rules (agent offline, critical file changed, Suricata high/medium, Zeek notice, many failed DNS lookups); offered once per key to existing organizations | Done |
| Request body size limit for every API route (before parsing) | Done |
| Rust agent `gyangmi-agent` (enroll, run, status): log tailing with rotation handling, file integrity (SHA-256), new processes, disk queue, backoff, revoke handling | Done (Linux; macOS partly, see limitations) |
| Hardened systemd unit; CI job (fmt, clippy, test, release build) | Done (CI not yet run: repo not pushed) |
| UI: Endpoint Inventory (list, details, revoke, tokens shown once with the exact command, policy editor), Network Monitoring, overview cards | Done |
| Tests: 142 backend, 18 agent, 17 unit, 12 browser end-to-end; agent tested live against the server | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | In the consolidated test guide at the end of Phase 09 |

## Module status

| Module | Backend | Frontend | Tests | Docs |
|---|---|---|---|---|
| 09 User and Access Management | Done | Done | Done | Done |
| 02 Log Management (uploads and agent collection) | Done | Done | Done | Done |
| 01 Security Dashboard (incident cards follow Phase 06) | Done | Done | Done | Done |
| 03 Detection Engine | Done | Done | Done | Done |
| 04 Alert Management | Done | Done | Done | Done |
| 05 Network Monitoring (Zeek, Suricata) | Done | Done | Done | Done |
| 06 Endpoint Monitoring (Rust agent) | Done | Done | Done | Done |
| All other modules | Not started | Not started | — | Designed in blueprint |

## Next implementation task

**Phase 06 — Incidents and threat intelligence.** Incident records that group alerts, with
timeline, notes, evidence (hashed, chain of custody) and status workflow; threat indicator
management with source, confidence and expiry, feed import, and matching against events.

## Remaining tasks (high level)

- Phase 06 incidents and threat intelligence
- Phase 07 MITRE ATT&CK
- Phase 08 response and reports
- Phase 09 final engineering and v1.0 release
