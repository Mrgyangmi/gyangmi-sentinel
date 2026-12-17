# Gyangmi Sentinel v1.0.0 — Release Notes

Release date: 2026-12-17

Gyangmi Sentinel v1.0.0 is the first feature-complete release of an open-source SIEM and
security monitoring platform written in Python (FastAPI) and Rust (endpoint agent), with a
React and TypeScript web interface.

> **Read before you deploy.** v1.0.0 is tested in a lab: automated backend, unit and browser
> tests, a dependency and static security scan, and a small benchmark. It has **not** been
> validated in production: no independent penetration test, no long-running load test and no
> high-availability setup. Use it on systems you own or are authorized to monitor, start with a
> pilot, and follow the checklist in [DEPLOYMENT.md](DEPLOYMENT.md).

## What is included

| # | Module | Highlights |
|---|---|---|
| 01 | Security Dashboard | Event and alert trends, alert queue health, rule and collection health, system health, cards for endpoints, network, incidents, intel, ATT&CK and response |
| 02 | Log Management | Ingest API with per-source keys, 8 log types (Linux auth and syslog, Windows Security, JSON apps, firewall, PostgreSQL, Zeek, Suricata), redaction, deduplication, integrity chain, Log Explorer, retention |
| 03 | Threat Detection Engine | 5 rule types, 18 built-in rules, versioning, dry-run on past events, worker with execution history |
| 04 | Alert Management | Deduplication and grouping, triage, assignment, suppressions, notifications (in-app and e-mail), escalation |
| 05 | Network Monitoring | Zeek and Suricata telemetry: connections, DNS, TLS, IDS alerts, network rules |
| 06 | Endpoint Monitoring | Rust agent for Linux: enrollment, inventory, health, log tailing, file integrity, processes, offline detection, revoke |
| 07 | Incident Management | Incidents with timeline, notes, hashed evidence with chain of custody, reports |
| 08 | Threat Intelligence | Indicators with source, confidence, expiry and analyst review; https feeds with SSRF protection; matching rule |
| 09 | User and Access Management | Argon2id, MFA (TOTP), lockout, sessions with rotating refresh tokens, RBAC (admin, analyst, viewer) enforced in the backend, tenant isolation, audit log |
| 10 | MITRE ATT&CK | Official STIX import, rule and incident mappings, coverage matrix, gaps, Navigator export |
| 11 | Response Automation | Playbooks with approval gates and separation of duties, manual tasks for disruptive work, webhooks, execution log, rollback |
| 12 | Reports and Compliance Evidence | 11 report types as PDF and CSV with SHA-256, schedules, compliance evidence mapped to ISO/IEC 27001:2022 Annex A for orientation (not a certification) |

## Final engineering in this release (Phase 09)

- **Security review:** `bandit` (no medium or high findings), `pip-audit`, `npm audit` and
  `cargo audit` (no known vulnerabilities), a secret scan of the whole Git history (no keys or
  tokens), and a review of headers, ports and container settings.
- **Hardening:** in production the backend and worker refuse to start with development
  passwords, a missing Elasticsearch password, no Redis, or `*` in CORS origins; the `ship`
  command accepts only http and https URLs; the frontend sends a Permissions-Policy header.
- **Performance:** each ingest request now waits for one Elasticsearch refresh instead of one
  per 500 events. In the lab benchmark this doubled single-source throughput (about 500 to
  about 970 events per second). `backend/scripts/benchmark.py` repeats the measurement.
- **CI:** static security analysis, Rust dependency audit, non-root container check and a
  history secret scan were added to the existing lint, test, end-to-end and build jobs.
- **Documentation:** [DEPLOYMENT.md](DEPLOYMENT.md) (deployment, TLS, backups, upgrades and a
  production checklist) and a test guide for macOS in Nepali
  ([MAC_TEST_GUIDE_NE.md](MAC_TEST_GUIDE_NE.md)).

## Tested

See [TEST_RESULTS.md](TEST_RESULTS.md) for the exact commands and numbers. Summary for this
release: 206 backend tests, 32 frontend unit tests, 18 agent tests and 20 browser end-to-end
tests passed in the development environment and against the Docker stack.

## Upgrade from 0.x

Back up PostgreSQL, pull, and run `docker compose up -d --build`; migrations 0001–0007 are
applied automatically. Rebuild the backend image: Phase 08 added Python packages (`fpdf2`,
`fonttools`, `pillow`).

## Known limitations

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). The most important ones: Windows agent
support is not included (Windows logs can be shipped as files); no high availability; internal
service traffic inside the Compose network is not encrypted; Sentinel performs no automated
containment; compliance evidence is not a certification.
