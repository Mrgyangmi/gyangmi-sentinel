# Test Results

Only results from commands that were actually executed are recorded here.

## 2026-12-17 — Fresh install check of the v1.0.0 zip (sandbox, Linux)

Every step of docs/MAC_TEST_GUIDE_NE.md was run on a fresh copy extracted from the release zip
(commit e10be49), with an empty database and new random secrets in `.env`. Sandbox differences:
Linux instead of macOS, Python 3.13 instead of 3.14, Google Chrome instead of Playwright's
Chromium, and the ATT&CK file was downloaded on the host and passed with `--file -` (the sandbox
proxy is not trusted inside containers). Nothing failed and no code change was needed.

| Guide step | Result |
|---|---|
| 2. Docker stack | images built from the real Dockerfiles; postgres, elasticsearch, redis, backend, frontend healthy, worker up; migrations 0001 → 0007 ran on start; `/health` → version 1.0.0; `/ready` → all ok |
| 3. Rules and ATT&CK | `bootstrap` → 18 rules; `seed-rules` → 0 added (already present); `attack-import` → v20.1, 15 tactics, 706 techniques |
| 4. Browser checklist | log source created in the UI; `ship --synthetic samples/linux_auth.log` → accepted=14; alerts raised (drawer shows MITRE ATT&CK and Response); 18 rules; MITRE matrix; playbook with a manual task shows "needs approval"; run waits for approval ("nobody can approve their own request") and was cancelled (stored as `cancelled`); Security summary PDF generated and downloaded (2 pages); Compliance shows "not a certification"; Endpoint, Network, Threat Intelligence and Overview pages open; 0 browser console errors |
| 5. Backend | new venv, `ruff check`, `ruff format --check` clean; `pytest -W error` → **206 passed**. All backend wheels also resolve for Python 3.14 on macOS arm64 (`pip download --only-binary`) |
| 6. Frontend | `npm ci`, lint, typecheck clean; `npm test` → **32 passed**; build OK |
| 7. End-to-end | new `e2e-lab` organization via `bootstrap`; `npx playwright test` → **20 passed** |
| 8. Agent | `cargo test` → **18 passed**; release build; `--version` → 1.0.0; token created in the UI; the two shown commands (enroll with `--allow-http`, run) → endpoint online within 30 s with CPU, memory and disk metrics |
| 9. Benchmark | 20,000 events, 965 events/s; search median 26 ms, slowest 34 ms |
| macOS | still pending on the owner's Mac (the agent's TLS library needs the Xcode command line tools' C compiler there) |

## 2026-12-17 — Phase 09 (Final engineering, v1.0.0)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **206 passed** (new: production start-up checks, `ship` URL scheme); `ruff check`, `ruff format --check` clean |
| Static analysis | `bandit -q -r app -ll` → no medium or high findings (two `urlopen` calls reviewed and marked `# nosec B310`; one low finding: a public token prefix) |
| Dependencies | `pip-audit -r requirements.txt`, `npm audit` (all and `--omit=dev`) and `cargo audit` (175 crates, RustSec database) → no known vulnerabilities |
| Secret scan | Git history (`git log -p --all`) checked for private keys, AWS keys, GitHub and Slack tokens → none; no `.env`, key or certificate files tracked |
| Containers | backend image runs as `sentinel`, frontend as uid 101; all ports bound to 127.0.0.1; read-only root filesystems; frontend headers include CSP and Permissions-Policy (checked with `curl -I`) |
| Agent | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` → **18 passed**; `gyangmi-agent --version` → 1.0.0 |
| Frontend | lint, typecheck (`tsc -b`) clean, `npm test` → **32 passed**, build OK (385 kB JS, 120 kB gzip) |
| Browser end-to-end (Docker) | rehearsal of the Mac guide: new organization `e2e-lab` created with `bootstrap`, then `E2E_BASE_URL=http://localhost:8080 E2E_ORG=e2e-lab ... npx playwright test` → **20 passed** |
| Benchmark (sandbox, 4 CPU, 15 GB RAM, Docker stack, ES heap 1 GB) | `scripts/benchmark.py --events 20000` (one source, 1,000-event batches sent one after another): before the change 500 events/s; after 968–972 events/s. Search of 20,000 events: median 17–22 ms, slowest 23–34 ms. A lab number for this machine only |
| CI workflow | new jobs and steps (bandit, cargo audit, non-root check, secret scan) were run locally with the same commands; the workflow has not run on GitHub yet (repository not published) |
| Mac | Pending: the owner runs docs/MAC_TEST_GUIDE_NE.md |

## 2026-12-17 — Phase 08 (Response and Reports)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **204 passed** (15 new response and report tests, including every report type as PDF and CSV); `ruff check` and `ruff format --check` clean |
| Dependencies | Added `fpdf2==2.9.0`, `fonttools==4.69.1`, `pillow==13.0.0`; `pip-audit -r requirements.txt` → no known vulnerabilities |
| Migration 0007 | upgrade → downgrade to 0006 → upgrade, `alembic check` → no changes; applied to the Docker database on backend start |
| Response tests | step validation; approval rules; permissions; manual run with rollback; approve, reject, cancel; requester cannot approve own run (403); manual task completion; webhook to a local test server (approval required, HTTP 500 fails the run, `continue_on_error`, masked URL round trip keeps the token); automatic trigger runs once per alert; tenant isolation |
| Report tests | catalogue and per-type permissions; all 11 types generate as PDF and CSV (MITRE fails clearly when ATT&CK is not loaded); content checks; period validation; CSV formula neutralization; schedules; tenant isolation |
| Frontend | lint clean, typecheck (`tsc -b`) clean, `npm test` → **32 passed**, build OK (first download 385 kB JS, 120 kB gzip; Response and Reports pages load on demand) |
| Browser end-to-end | `npx playwright test` → **20 passed** against the dev server and **20 passed** against the Docker stack (http://localhost:8080). New: analyst requests a playbook run on an incident and cannot approve it; admin approves, records the manual task, run completes; reports generated as CSV and PDF and downloaded |
| Docker | backend image rebuilt with the new dependencies; worker runs detection, automatic playbooks and report schedules without errors; a compliance PDF generated through the API was inspected visually |
| Mac | Not yet run on the owner's Mac (consolidated guide at the end of Phase 09) |

## 2026-12-12 — Phase 07 (MITRE ATT&CK)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **189 passed** (19 new ATT&CK tests); `ruff check` and `ruff format --check` clean. No dependency changes |
| Migration 0006 | upgrade → downgrade to 0005 → upgrade, `alembic check` → no changes. On the Docker database (existing data) the data step added 18 built-in mappings for 13 rules |
| Real ATT&CK import (Docker) | `attack-import --file -` with the official `enterprise-attack-20.1.json` (sha256 `539a843a…`) → 15 tactics, 706 active techniques (479 sub-techniques), 149 revoked, 12 deprecated; second run → "already loaded (same file)". Download path: `attack-import` (no arguments) against a scratch database fetched the latest release from MITRE's repository (v20.1, same SHA-256) in 4.5 s |
| Frontend | lint clean, typecheck clean, `npm test` → **26 passed**, build OK (first download 384 kB JS, 120 kB gzip; the ATT&CK page loads on demand) |
| E2E vs dev server | **16 passed** |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` → **16 passed** |
| Flaky test found and fixed | In two full runs, "the incident list filters…" failed once: with pages loading on demand, the test selected the "Status" filter before the Incident Center had replaced the Overview (it matched the Overview's "Collection status" panel). The test now waits for the page heading and matches the label exactly; then 16/16 on both targets |
| Bugs found | Rule mapping accepted malformed IDs as "unknown technique" (now a 422 validation error); the read-only backend container could not read a copied file, so `--file -` (standard input) was added |

ATT&CK tests use a labelled fixture: a 36-technique subset of the official v20.1 bundle with
shortened descriptions (`backend/tests/fixtures/attack-enterprise-subset.json`). They cover:
STIX parsing (matrix order, sub-techniques, revoked-by, deprecated), rejection of non-JSON,
non-bundle and matrix-less files, idempotent import and parent links, the official-URL check
(http, other hosts and other repositories refused; version string validated), CLI import from a
file and from standard input, the "not loaded" error, tactic/technique listing and search
(revoked and deprecated hidden), technique detail, built-in rule mappings (all built-in IDs are
active in v20.1), mapping validation (unknown, revoked with replacement, deprecated, malformed)
and audit, viewer write refusals, coverage states (covered, partial, none), disabled rules not
counted, gaps with tactic filter, Navigator layer, platform filter, alert technique snapshot and
30-day counts in coverage and the overview, incident techniques (duplicate, revoked, bad
confidence, timeline, report, removal) and tenant isolation.

## 2026-12-12 — Phase 06 (Incidents and Threat Intelligence)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **170 passed** (28 new incident/intel tests); `ruff check` and `ruff format --check` clean |
| Migration 0005 | upgrade → downgrade to 0004 → upgrade, `alembic check` → no changes |
| Frontend | lint clean, typecheck clean, `npm test` → **21 passed**, build OK (first download 383 kB JS, 120 kB gzip; larger pages load on demand) |
| E2E vs dev server | **14 passed** |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` → **14 passed** |
| Upload limits through nginx | 3 MB evidence file → 201; 5 MB → 413 |
| Bugs found | Zeek/Suricata DNS names kept their original case, so a lower-case domain indicator did not match `BAD.example.net` (names are now stored lower-case); closing a resolved incident asked for the summary again; the alert drawer's "Add" buttons became ambiguous; the first bundle passed 500 kB (pages are now split). |

Incident/intel tests cover: indicator classification and refanging (12 cases), text and CSV
parsing, SSRF refusals (http, credentials, loopback, IPv6 loopback, link-local metadata,
private ranges, file://), insecure lab setting refused in production, indicator create /
review / update / delete with permissions and audit, imports that never override a review,
tenant isolation of indicators and incidents, feed download (local HTTP server), errors kept
on the feed, redirects and oversized feeds refused, worker schedule, `indicator_match` alerts
(confidence threshold, false positives, confirmed-only, expiry, hit counts, rule dry run),
incident lifecycle (numbering, severity from alerts, assignee permission, transitions,
summary rule, reopen, notes, unlink with reason, filters, timeline, stats, dashboard), evidence
(hash mismatch, path names refused, invalid base64, event and alert snapshots, download
headers, verification, tampering detected, custody order, report contents), evidence size limit.

## 2026-12-12 — Phase 05 (Endpoint and Network Monitoring)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **142 passed** (24 new endpoint/network tests); `ruff check` clean; `pip-audit` → no known vulnerabilities |
| Migration 0004 | upgrade → downgrade to 0003 → upgrade, `alembic check` → no changes |
| Agent (Rust 1.97) | `cargo fmt --check`, `cargo clippy --all-targets -D warnings` clean; `cargo test` → **18 passed**; `cargo build --release` OK; `cargo audit` → no warnings (chrono was replaced after it was reported unmaintained) |
| Agent live test | Against the backend in Docker, directly and through the nginx proxy: enroll (plain http refused without `--allow-http`, token reuse refused), 7 log lines (6 accepted, 1 unparseable line reported), file created/modified events with SHA-256, new `sleep` processes reported once, heartbeat metrics, brute-force and "login after failures" alerts raised by the worker from agent logs, revoke → agent exits with code 2; 2,897 lines sent in size-bounded batches of 500 through the proxy |
| Frontend | lint clean, typecheck clean, `npm test` → **17 passed**, build OK (JS 457 kB, 135 kB gzip), `npm audit` → 0 vulnerabilities |
| E2E vs dev server | **12 passed** |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` → **12 passed** |
| Bugs found | Agent: copy-truncated log files that grew past the old offset were read mid-line (now detected by a fingerprint of the first bytes); process count was always 0. Backend: an agent log source could be created by hand or given a source key (now refused); request bodies were not size-limited before parsing on JSON routes (now limited globally). E2E: alert test lines used a fixed 10:00 time and a small address pool (now current time and a per-run host filter). |

Endpoint/network tests cover: Zeek and Suricata normalizers and rejections, agent normalizer
(log, fim, process; status refused from agents), token lifecycle (single use, expiry, revoke,
permissions), heartbeat and policy, policy validation, agent events stored under the enrolled
host, alerts from agent events, offline and recovery events, revoke, tenant isolation, network
overview, network rules, built-in rules offered to existing organizations, dashboard sections,
oversized bodies refused, agent sources protected.

## 2026-12-12 — Phase 04 (Security Overview)

| Item | Value |
|---|---|
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **118 passed** (10 new dashboard tests); `ruff check` clean |
| Frontend | lint clean, typecheck clean, `npm test` → **13 passed**, build OK (JS 432 kB, 130 kB gzip), `npm audit` → 0 vulnerabilities |
| E2E vs dev server | **10 passed** (backend + worker in Docker) |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` → **10 passed** |
| Bug found by E2E | The overview's own "Log Explorer" link made sidebar clicks in tests ambiguous; tests now click inside the sidebar navigation. |

Dashboard tests cover: sign-in required, unknown range rejected, empty organization (all zeros,
worker "never_run"), real activity (event totals, failures, previous period, top IPs, alert counts
and trend summing to the total, mean time to acknowledge/resolve, top rules, rule and collection
health, 7- and 30-day intervals), sections hidden by permission (user with no role sees only
system health; viewer sees all read sections), tenant isolation, silent sources and failing rules,
stale worker, Elasticsearch failure not blanking other sections, alert counts by creation time.

## 2026-12-12 — Phase 03 (Detection Engine and Alerts)

| Item | Value |
|---|---|
| Environment | Linux container, Python 3.13, PostgreSQL 16, Elasticsearch 9.3.3 (security on), Redis 8.2, Node 22.23, Chrome |
| Backend | `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1 pytest -W error` → **108 passed** (23 new detection tests); `ruff check` and `ruff format --check` clean; `pip-audit` → no known vulnerabilities |
| Migration | `alembic upgrade head` → `downgrade 0002` → `upgrade head` succeeded; `alembic check` → no differences |
| Frontend | lint clean, typecheck clean, `npm test` → **11 passed**, build OK (JS 422 kB, 127 kB gzip), `npm audit` → 0 vulnerabilities |
| E2E vs dev server | `npm run test:e2e` (backend + worker in Docker) → **9 passed** |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` against postgres, elasticsearch, redis, backend, worker, frontend → **9 passed** |
| Worker in Docker | Logged "seeded 11 built-in detection rules"; first cycle created 10 alerts from the synthetic samples; later cycles created none (deduplication) |
| Bugs found by E2E | Alerts list URL had two `?` so the status filter broke the request (fixed: `apiRequest` accepts repeated query values). Detection settle delay hid events younger than the delay (made configurable, default 10 s). |

Detection tests cover: rule validation (bad fields, operators, CIDR, regex-free), sequence ordering,
every built-in rule on the synthetic samples (expected alert counts, no duplicates on the next
cycle), threshold windows, alert merge and resolve, sequence and new-value rules, suppressions
(including CIDR and expiry), triage permissions (viewer cannot change alerts), tenant isolation,
notifications and escalation, rule versioning and restore, the dry-run test endpoint, a broken
rule not stopping other rules, and e-mail delivery to a local SMTP test server.

New E2E scenarios: synthetic brute-force events → worker raises an alert → admin opens it,
acknowledges, comments, resolves as true positive with a comment and follows the Log Explorer
link; a rule test on past events shows the match and says that no alerts are created.

Not tested in this phase: real SMTP provider, detection throughput with large event volumes, macOS.

## 2026-12-12 — Phase 02 on owner's Mac

| Item | Value |
|---|---|
| Environment | macOS, Apple Silicon, Docker Desktop |
| Docker stack | `docker compose up -d --build` → all 5 services healthy (reported by owner) |
| MFA | Enabled for the admin with the new QR code (reported by owner) |
| Sample shipping | `ship --synthetic samples/linux_auth.log` → `accepted=14 duplicates=0 failed=0` (owner's terminal output) |
| Issues found | 4 of 6 sample files were missing from the zip (`*.log` ignore rule, fixed); typing the `gsk_...` placeholder literally; Finder created `gyangmi-sentinel 2`. Fixed: `ship` now prompts for the key (hidden) or reads `SENTINEL_SOURCE_KEY`, rejects placeholders; guide uses `unzip`. |

## 2026-12-12 — Phase 02 follow-up (key prompt)

`pytest -W error` with `SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1` → **85 passed** (7 new CLI
tests). Hidden prompt checked through `docker compose exec` with a pseudo-terminal: accepted=4;
`--source-key 'gsk_...'` → clear error, exit code 2.

## 2026-12-12 — Phase 02 (Security Data Pipeline)

| Item | Value |
|---|---|
| Environment | Linux container, Python 3.13, PostgreSQL 16, Elasticsearch 9.3.3 (security on), Redis 8.2, Node 22.23, Chrome for Testing 158 |
| Backend | `SENTINEL_REQUIRE_ES=1 pytest` → **75 passed**; `SENTINEL_REQUIRE_REDIS=1 pytest tests/test_rate_limit_redis.py` → **3 passed** (78 total); `ruff check` clean |
| Migration | `alembic upgrade head` → `downgrade 0001` → `upgrade head` all succeeded |
| Frontend | lint clean, typecheck clean, `npm test` → **11 passed**, build OK (JS 388 kB, 120 kB gzip), `npm audit` → 0 vulnerabilities |
| E2E vs dev servers | `npm run test:e2e` → **7 passed** (backend with Elasticsearch + Redis) |
| E2E vs Docker stack | `E2E_BASE_URL=http://localhost:8080` against `docker compose` (postgres, elasticsearch, redis, backend, frontend all healthy) → **7 passed** |
| Sample data | `python -m app.cli ship --synthetic` of all 6 sample files into the Docker stack → 38 accepted, 0 failed |
| Bugs found by E2E | Log source event count stayed stale until reload (fixed: refetch on open). Sign-in rate limit (10/min) is hit by the E2E suite when re-run quickly; CI raises it to 30 for the E2E job only. |

New backend tests: 20 normalizer cases (all 6 log types, redaction, timestamps), 11 ingest/search
cases (keys, tenant isolation, duplicates, failures, integrity tamper detection, retention,
pagination, stats, permissions), 3 Redis limiter cases. New E2E scenarios: admin creates a log
source in the UI, sends synthetic events with the key, re-sends them (counted as duplicates),
finds them by host and outcome, opens event details, sees the rejected line under Ingestion
failures and verifies the hash chain; Security Events filters by a top source IP; MFA setup shows
a QR code and the manual key.

Not tested in this phase: Fluent Bit as a collector, ingestion throughput, macOS (owner run pending).

## 2026-12-12 — Phase 01b (Frontend foundation)

| Item | Value |
|---|---|
| Environment | Linux container, Node 22.23, Chrome for Testing 158, backend on Python 3.13 + PostgreSQL 16.15 |
| Lint / types | `npm run lint` → clean; `npm run typecheck` → clean |
| Unit tests | `npm test` (Vitest 5.1.2) → **11 passed** in 4 files (incl. remembered organization, added after owner feedback) |
| Build | `npm run build` → success (JS 335 kB, 104 kB gzip) |
| Dependency audit | `npm audit` → 0 vulnerabilities |
| E2E vs dev servers | `npm run test:e2e` (Playwright 1.66) against Vite dev + uvicorn → **4 passed** |
| E2E vs Docker stack | Same suite with `E2E_BASE_URL=http://localhost:8080` against `docker compose` (postgres + backend + nginx frontend) → **4 passed** |
| Docker checks | All 3 services healthy; nginx serves security headers (CSP, X-Frame-Options) on SPA routes; login through `/api` proxy works; login history records the client IP, not the proxy IP |
| Backend regression | `pytest` → 44 passed, 0 warnings |
| Bug found by E2E | Role checkboxes were nested inside a `<label>` (wrong accessible names). Fixed with `<fieldset>`. |

E2E scenarios: wrong credentials rejected with generic message; admin creates an analyst through
the UI and the audit log shows `user.create`; planned modules show "Planned for Phase X" with no
data; analyst cannot see or open User Management (backend and UI) and can sign out.

## 2026-12-12 — Phase 01 on owner's Mac

| Item | Value |
|---|---|
| Environment | macOS on Apple Silicon (arm64), Python 3.14, PostgreSQL 16.16 (Homebrew) |
| Command | `cd backend && pytest -v` (run by the project owner) |
| Result | **44 passed, 3 warnings** in 5.84 s |
| Warnings | Starlette `httpx` → `httpx2` deprecation (x1); Alembic `path_separator` deprecation (x2) |
| Follow-up | Both warnings fixed: dev dependency switched to `httpx2==2.18.1`, `path_separator = os` added to `alembic.ini`. Re-run in the Linux container: 44 passed, 0 warnings. |

## 2026-12-12 — Phase 01 (Project Foundation)

| Item | Value |
|---|---|
| Environment | Linux container, Python 3.13.18, PostgreSQL 16.15 (local), 4 vCPU / 15 GB |
| Command | `cd backend && pytest -v` |
| Result | **44 passed, 0 failed** in ~9.4 s |
| Lint | `ruff check .` → All checks passed; `ruff format --check .` → all files formatted |
| Dependency audit | `pip-audit -r requirements.txt` → No known vulnerabilities found |
| Migration | `alembic upgrade head` → `alembic downgrade base` → `alembic upgrade head` succeeded |
| Docker | Backend image built; `docker compose up` → postgres healthy, backend healthy; `/health` 200, `/ready` 200 |
| Docker smoke test | `python -m app.cli bootstrap` inside container → login → `/api/v1/auth/me` returned admin with 27 permissions; `/api/v1/roles` returned admin (27), analyst (18), viewer (10) |
| GitHub Actions | Not yet run (repository not yet pushed) |

Note: in the build sandbox the Docker build needed a proxy CA certificate injected into a
temporary copy of the build context. The committed Dockerfile is unchanged and does not need
this on a normal machine.

### Test cases

| File | What it covers |
|---|---|
| `test_security_unit.py` | Argon2id hashing, password policy, JWT roundtrip, tamper / wrong-key / `alg=none` rejection, TOTP, token hashing, audit redaction, built-in role definitions |
| `test_health.py` | Liveness, readiness with DB check, security headers, request ID, OpenAPI routes |
| `test_auth.py` | Login success + history + audit, case-insensitive email, generic failure messages, no password echo in validation errors, unknown field rejection, lockout after 5 failures, rate limiting (429), token required, `/me`, refresh rotation and reuse detection, logout revocation, password change revoking other sessions, full MFA enrol/login/disable |
| `test_users_rbac.py` | Create/list/search/filter users, validation (weak password, unknown role, duplicate email), backend RBAC for analyst/viewer (403), role change and deactivation revoke sessions immediately, last-admin and self-deactivation protection, session list/revoke, unlock, **cross-organization isolation (404)**, audit log and login history, pagination bounds |

### Raw summary

```
tests/test_auth.py::test_login_success_returns_tokens_and_records_history PASSED
tests/test_auth.py::test_login_email_is_case_insensitive PASSED
tests/test_auth.py::test_login_failures_use_generic_message PASSED
tests/test_auth.py::test_validation_errors_do_not_echo_password PASSED
tests/test_auth.py::test_unknown_fields_are_rejected PASSED
tests/test_auth.py::test_account_locks_after_repeated_failures PASSED
tests/test_auth.py::test_rate_limit_on_login PASSED
tests/test_auth.py::test_protected_endpoint_requires_token PASSED
tests/test_auth.py::test_me_returns_roles_and_permissions PASSED
tests/test_auth.py::test_refresh_rotates_and_detects_reuse PASSED
tests/test_auth.py::test_logout_revokes_access_token PASSED
tests/test_auth.py::test_change_password_revokes_other_sessions PASSED
tests/test_auth.py::test_mfa_enrollment_login_and_disable PASSED
tests/test_health.py::test_health PASSED
tests/test_health.py::test_ready_checks_database PASSED
tests/test_health.py::test_security_headers_and_request_id PASSED
tests/test_health.py::test_openapi_lists_versioned_routes PASSED
tests/test_security_unit.py::test_password_hash_is_argon2id_and_verifies PASSED
tests/test_security_unit.py::test_verify_password_with_missing_hash_returns_false PASSED
tests/test_security_unit.py::test_password_policy_rejects_weak_passwords[Short1!-at least] PASSED
tests/test_security_unit.py::test_password_policy_rejects_weak_passwords[alllowercase1!xx-upper-case] PASSED
tests/test_security_unit.py::test_password_policy_rejects_weak_passwords[ALLUPPERCASE1!XX-lower-case] PASSED
tests/test_security_unit.py::test_password_policy_rejects_weak_passwords[NoDigitsHere!!xx-digit] PASSED
tests/test_security_unit.py::test_password_policy_rejects_weak_passwords[NoSymbols1234xxX-symbol] PASSED
tests/test_security_unit.py::test_password_policy_rejects_email_as_password PASSED
tests/test_security_unit.py::test_password_policy_accepts_strong_password PASSED
tests/test_security_unit.py::test_access_token_roundtrip PASSED
tests/test_security_unit.py::test_access_token_rejects_tampering_and_wrong_key PASSED
tests/test_security_unit.py::test_access_token_rejects_none_algorithm PASSED
tests/test_security_unit.py::test_totp_verification PASSED
tests/test_security_unit.py::test_token_hash_is_deterministic_sha256 PASSED
tests/test_security_unit.py::test_redaction_masks_sensitive_keys_recursively PASSED
tests/test_security_unit.py::test_builtin_roles_reference_known_permissions PASSED
tests/test_users_rbac.py::test_admin_creates_and_lists_users PASSED
tests/test_users_rbac.py::test_create_user_validation PASSED
tests/test_users_rbac.py::test_viewer_and_analyst_permissions_are_enforced_by_backend PASSED
tests/test_users_rbac.py::test_role_change_takes_effect_immediately PASSED
tests/test_users_rbac.py::test_deactivation_revokes_access_and_blocks_login PASSED
tests/test_users_rbac.py::test_cannot_remove_last_admin_or_deactivate_self PASSED
tests/test_users_rbac.py::test_revoke_sessions_and_session_listing PASSED
tests/test_users_rbac.py::test_unlock_user PASSED
tests/test_users_rbac.py::test_tenant_isolation PASSED
tests/test_users_rbac.py::test_audit_log_and_login_history PASSED
tests/test_users_rbac.py::test_pagination_bounds PASSED
============================== 44 passed in 9.65s ==============================
```

### Not yet measured

Detection accuracy, false positive rate, event processing latency, ingestion failure rate,
alert latency and API response time under load. These need Phases 02–03 and are measured in
Phase 09.
