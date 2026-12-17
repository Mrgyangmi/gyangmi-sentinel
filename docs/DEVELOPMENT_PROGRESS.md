# Development Progress

Last updated: 2026-12-17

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
| Endpoint and network cards | Done in Phase 05; incident and threat intelligence cards done in Phase 06 |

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

## Phase 06 — Incidents and Threat Intelligence (done)

| Step | Status |
|---|---|
| Migration 0005: incidents, incident alerts, notes, history, evidence, custody, threat feeds, threat indicators; `indicator_match` rule type | Done (upgrade/downgrade/upgrade tested, `alembic check` clean) |
| Incidents: per-organization numbers (INC-0001), classification, severity (defaults to the highest linked alert), assignee (must hold `incidents:write`) | Done |
| Status workflow open → investigating → contained → resolved → closed, reopen; resolution summary required | Done |
| Link/unlink alerts (unlink needs a reason), immutable notes, history, timeline (analyst actions + observed activity) | Done |
| Evidence: file upload (≤ 4 MB), event snapshot, alert snapshot; SHA-256 at collection; verify; download as attachment; chain-of-custody log | Done |
| Incident report download (Markdown) with evidence hashes and a "not proof" statement | Done |
| Threat indicators: IPv4/IPv6, domain, URL, SHA-256/SHA-1/MD5; refanging; source, confidence, category, tags, expiry | Done |
| Review: unverified / confirmed / false positive (note required); imports and feeds are never auto-confirmed | Done |
| Pasted list and CSV import; feeds over https with SSRF protection (public addresses only, no redirects, size and time limits) | Done |
| Worker refreshes due feeds; indicator expiry; hit counts | Done |
| Built-in rule "Threat intelligence indicator observed" (`indicator_match`, confidence ≥ 50; false positives and expired indicators never match) | Done |
| DNS names stored lower-case by the Zeek/Suricata normalizers (exact matching) | Done |
| UI: Incident Center, incident page, Threat Intelligence (indicators, review, import, feeds), alert → incident actions, overview cards | Done |
| Route-level code splitting (initial bundle 383 kB) | Done |
| Tests: 170 backend, 21 unit, 14 browser end-to-end (dev server and Docker) | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | In the consolidated test guide at the end of Phase 09 |

## Phase 07 — MITRE ATT&CK (done)

| Step | Status |
|---|---|
| Migration 0006: ATT&CK versions, tactics, techniques; rule and incident technique mappings; `alerts.attack_techniques`; built-in mappings for existing rules | Done (upgrade/downgrade/upgrade tested, `alembic check` clean; data step verified on the Docker database: 18 mappings) |
| Import of the official Enterprise ATT&CK STIX 2.1 bundle (`attack-import`, download from MITRE's `attack-stix-data` repository or `--file`/stdin) with SHA-256, version and idempotency | Done (v20.1 loaded in Docker: 15 tactics, 706 active techniques of which 479 sub-techniques, 149 revoked, 12 deprecated) |
| Built-in rules mapped to techniques (13 rules); analysts change mappings per rule (validated: unknown, revoked with replacement, deprecated are refused; audited) | Done |
| Alerts keep a snapshot of their rule's techniques at creation | Done |
| Coverage matrix (covered / partial / not covered, per platform), gaps, technique search and detail, ATT&CK Navigator layer export | Done |
| Incident techniques recorded by analysts with confidence (suspected / likely / confirmed) and note; history, audit, report section | Done |
| UI: MITRE ATT&CK page, rule mapping editor, alert drawer techniques, incident techniques panel, overview card | Done |
| Tests: 189 backend, 26 unit, 16 browser end-to-end (dev server and Docker) | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | In the consolidated test guide at the end of Phase 09 |

## Phase 08 — Response and Reports (done)

| Step | Status |
|---|---|
| Migration 0007: response playbooks, executions, step runs, reports, report schedules | Done (upgrade/downgrade/upgrade tested, `alembic check` clean; applied in Docker) |
| Playbooks (manual or automatic on new alerts by severity/rule) with six actions: notify, comment, assign, create incident, webhook, manual task; versioned and audited | Done |
| Approval gates: webhooks always, disruptive manual tasks by default, any step on request; requester cannot approve their own run (separation of duties) | Done |
| Sentinel performs no destructive actions: host isolation, IP blocking and account changes are manual tasks done by a person in the right tool after approval | Done (by design) |
| Execution log per step (decision, who, when, output, error), cancel, rollback of reversible steps (assignments) | Done |
| Webhooks: https only, public addresses only, no redirects, 10 s timeout; URL query strings masked in the API | Done |
| Reports: 11 types (security summary, alerts, incidents, user activity, audit, endpoints, threat intel, MITRE, retention, response, compliance evidence) as PDF or CSV, SHA-256 per file, permission per type, audited downloads | Done |
| Scheduled reports (daily, weekly, monthly) generated by the worker for the previous full period | Done |
| Compliance evidence mapped to ISO/IEC 27001:2022 Annex A for orientation only, labelled "not a certification" in the UI and the file | Done |
| UI: Response Workflows page (runs, playbooks, editor, approvals, manual tasks), run playbook from alerts and incidents, Reports page (generate, download, schedules), overview card | Done |
| Tests: 204 backend, 32 unit, 20 browser end-to-end (dev server and Docker) | Done (see TEST_RESULTS.md) |
| Owner tests on Mac | In the consolidated test guide at the end of Phase 09 |

## Phase 09 — Final Engineering (done)

| Step | Status |
|---|---|
| Security review: `bandit` (0 medium/high after review), `pip-audit`, `npm audit`, `cargo audit` (0 known vulnerabilities), Git history secret scan (clean), headers, ports, containers | Done |
| Hardening: stricter production start-up checks (backend and worker), `ship` URL scheme check, Permissions-Policy header | Done (2 new tests) |
| Performance: one Elasticsearch refresh wait per ingest request; benchmark script | Done (about 500 → 970 events/s in the lab) |
| CI: bandit, cargo audit, non-root container check, history secret scan | Done (run locally; GitHub run pending until the repository is published) |
| Deployment guide and production checklist; release notes; security policy | Done |
| Version 1.0.0 (backend, frontend, agent) | Done |
| Test guide for macOS in Nepali | Done (docs/MAC_TEST_GUIDE_NE.md) |
| Owner tests on Mac | Waiting for the owner |

## Module status

| Module | Backend | Frontend | Tests | Docs |
|---|---|---|---|---|
| 09 User and Access Management | Done | Done | Done | Done |
| 02 Log Management (uploads and agent collection) | Done | Done | Done | Done |
| 01 Security Dashboard | Done | Done | Done | Done |
| 03 Detection Engine | Done | Done | Done | Done |
| 04 Alert Management | Done | Done | Done | Done |
| 05 Network Monitoring (Zeek, Suricata) | Done | Done | Done | Done |
| 06 Endpoint Monitoring (Rust agent) | Done | Done | Done | Done |
| 07 Incident Management | Done | Done | Done | Done |
| 08 Threat Intelligence | Done | Done | Done | Done |
| 10 MITRE ATT&CK Mapping | Done | Done | Done | Done |
| 11 Response Automation | Done | Done | Done | Done |
| 12 Reports and Compliance Evidence | Done | Done | Done | Done |

## Next implementation task

All nine phases are implemented. Next: the owner runs [MAC_TEST_GUIDE_NE.md](MAC_TEST_GUIDE_NE.md)
on the Mac, then publishes the repository to GitHub so CI runs there. Ideas after v1.0
(not started): Windows agent, high availability, image vulnerability scanning in CI, request
signing for webhooks, report retention.
