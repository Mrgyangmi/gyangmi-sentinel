# Known Limitations

Honest list of what is not done or not yet hardened. Updated every phase.

## v1.0.0 summary (read this first)

1. **Not validated in production.** Tests ran in a development sandbox and on the owner's Mac.
   There has been no independent penetration test, no multi-day load test and no
   high-availability or disaster-recovery exercise. Follow the checklist in
   [DEPLOYMENT.md](DEPLOYMENT.md) and treat the first deployment as a pilot.
2. **Single node.** One PostgreSQL, one Elasticsearch node, one Redis, one worker. No
   clustering, failover or horizontal scaling of the worker.
3. **Traffic inside the Compose network is not encrypted** (backend to PostgreSQL,
   Elasticsearch and Redis). All service ports are bound to localhost; TLS for users and agents
   is terminated by your reverse proxy.
4. **Throughput is modest and measured only in the lab:** about 970 events per second for one
   source sending 1,000-event batches one after another (4 CPU sandbox, details in
   TEST_RESULTS.md). Each request waits until its events are searchable. Your numbers will
   differ; measure with `backend/scripts/benchmark.py`.
5. **Endpoint agent is Linux only.** Windows events can be shipped as JSON files.
6. **No automated containment** (by design): see Phase 08.
7. **Backups are your responsibility:** the guide describes `pg_dump` and Elasticsearch
   snapshots; nothing is scheduled automatically.
8. **The CI pipeline has not run on GitHub yet** because the repository is not published yet.
   Each job's commands were run locally (see TEST_RESULTS.md).

The sections below list the detailed limitations of each phase.

## Phase 01

1. **Refresh token in `sessionStorage`.** The access token lives only in memory, but the
   refresh token is readable by JavaScript in the same tab, so an XSS bug could steal it.
   Mitigations: strict CSP, React escaping, and `dangerouslySetInnerHTML` used only for the
   locally generated MFA QR code SVG. Planned: move the
   refresh token to an `HttpOnly`, `Secure`, `SameSite=Strict` cookie with CSRF protection.
2. ~~Rate limiting is in-process memory.~~ Fixed in Phase 02: Redis-backed when
   `SENTINEL_REDIS_URL` is set (falls back to memory if Redis is unreachable).
3. **TOTP secrets are stored unencrypted** in `users.mfa_secret`. Planned: application-level
   encryption with a key from the environment (Fernet) before v1.0.
4. **No MFA recovery codes.** An admin must disable MFA for a locked-out user by direct
   database action today; an admin "reset MFA" endpoint and recovery codes are planned.
5. **No email-based password reset** (email delivery arrives with alert notifications, Phase 03).
6. **Single database role.** The design separates `sentinel_app` (DML) and migrator (DDL) roles
   and makes `audit_logs` append-only via grants; Compose still uses one owner role.
7. **No TLS in the Compose file.** Put a reverse proxy (Caddy / Nginx) in front for any
   non-local use. Documented in Phase 09 deployment guide.
8. **Organizations are created only through the CLI.** No multi-tenant admin API yet.
9. **Custom roles** are supported by the schema but have no API yet (built-in roles only).
10. **CI has not run yet** because the repository has not been pushed to GitHub.
12. ~~MFA setup shows the key as text only.~~ Fixed in Phase 02: QR code rendered locally in the
    browser (no external QR service).
11. **No performance measurements yet.** Targets in the specification are not validated.
13. **Custom role editing UI** does not exist (built-in roles only, matching the API).

## Phase 02

1. **The backend uses the `elastic` superuser.** Planned: a dedicated Elasticsearch role and API
   key limited to `sentinel-events-*` indices (Phase 09 hardening).
2. **No TLS between containers** (Elasticsearch HTTP TLS is off in Compose). Fine on one laptop;
   not for a network deployment.
3. **Ingestion is synchronous.** The API writes to Elasticsearch before answering; there is no
   queue yet, so very large bursts are slowed by the rate limit (600 requests/min per source).
   A Redis Streams buffer is planned if measurements show the need.
4. **The integrity chain covers batch records, not each Elasticsearch document.** It proves that
   batch metadata was not changed or removed; someone with direct Elasticsearch admin access
   could still change stored documents. Each document keeps the SHA-256 of its raw line.
5. **Timestamps without a time zone are treated as UTC.** Syslog lines (RFC 3164) have no year
   or zone; the year is inferred (with rollover at New Year).
6. **No archive or snapshot.** Retention deletes old events; Elasticsearch snapshots to cold
   storage are not configured.
7. **No collector agent yet.** Lab collection uses the `ship` CLI or Fluent Bit's `http` output
   (Filebeat cannot send to a plain HTTP API). The Rust agent arrives in Phase 05.
8. **Windows events must be JSON** (for example from Winlogbeat or NXLog). Raw `.evtx` files are
   not parsed.
9. **Normalizers cover common formats only.** Lines that do not match are kept as ingestion
   failures for review rather than guessed.

## Phase 03

1. **Detection runs every 30 seconds, not in real time.** Events become visible to rules after a
   10-second settle delay (`SENTINEL_DETECTION_SETTLE_SECONDS`), so an alert can take up to about
   40 seconds after ingestion.
2. **Rule language is a deliberate subset.** No regular expressions, no time-of-day conditions,
   no joins across organizations, no Sigma import yet. Each scan reads at most 1000 events per
   group (`SENTINEL_DETECTION_MAX_EVENTS_PER_QUERY`) and 500 groups per rule.
3. **Threat-intelligence matching and file-integrity rules were not in this phase.** They were
   added in Phases 05 and 06.
4. **Rules were tuned only on synthetic samples.** Expect false positives on real logs; use
   suppressions and the dry-run test before enabling custom rules.
5. **Rule run history is kept for 7 days.** Alerts and their history are kept.
6. **E-mail needs your own SMTP server.** Without `SENTINEL_SMTP_HOST`, only in-app
   notifications are sent. E-mail was tested against a local test SMTP server only.
7. **One worker process.** Extra workers wait on a lock; there is no horizontal scaling of
   detection yet.

## Phase 04

1. **The overview is computed on every request** (no cache). It refreshes every 30 seconds per
   open browser tab; fine for a lab, measure before large deployments.
2. **Incident cards were added in Phase 06.**
3. **"Silent source" means no events for 24 hours.** The threshold is fixed, not per source.
4. **Mean times are averages of alerts created in the range**, so a few very old alerts can
   skew them; medians are not computed.

## Phase 05

1. **The agent targets Linux.** On macOS it reports inventory, metrics, processes and file
   integrity, and tails plain-text logs, but macOS keeps most system logs in the unified log,
   which the agent does not read. Windows is not supported yet.
2. **Log lines can be missed** if a file is written and rotated away between two polls (2 s),
   and a line longer than 32 KiB is cut.
3. **The first process snapshot after start is a baseline** and is not reported; processes that
   start and exit between two snapshots (default 60 s) are not seen. This is metadata polling,
   not kernel auditing (auditd/eBPF are not used).
4. **File integrity is periodic scanning** (default every 5 minutes, at most 20,000 files, depth
   8, hashes up to 50 MB), not real-time. Symbolic links are not followed.
5. **The agent queues at most 50,000 events on disk.** Older events are dropped when it is full,
   and the count is shown on the endpoint.
6. **Plain http between agent and server is allowed only with `--allow-http`** for a lab on a
   trusted network. Production needs https (deployment guide in Phase 09).
7. **Zeek and Suricata are not installed or run by Gyangmi Sentinel.** You run them on a network
   you own or are authorized to monitor and send their JSON logs (upload or agent). No packet
   contents are stored; Suricata `payload` fields are not indexed.
8. **Zeek logs must be JSON** (`LogAscii::use_json=T`); the tab-separated format is not parsed.
9. **An IDS alert is a signature match**, not proof of compromise.

## Phase 06

1. **Evidence is stored in PostgreSQL, up to 4 MB per file** (`SENTINEL_EVIDENCE_MAX_BYTES`),
   uploaded as base64. Large disk images or packet captures belong in dedicated evidence
   storage; record their hash and location in a note or a small file instead.
2. **Evidence integrity is a SHA-256 recorded at collection plus a custody log.** It detects
   changes to stored content, but it is not a digital signature or a trusted timestamp, and a
   database administrator could change both the content and the hash. It is not a substitute
   for a formal forensic process.
3. **An event snapshot is a copy of the event as it is now.** If the original is removed by
   retention later, the snapshot stays with the incident.
4. **Indicator matching is exact.** A domain indicator matches that exact name (not its
   subdomains), URLs must match exactly after normalization, and only the fields listed in
   API.md are compared. No regular expressions, CIDR ranges or fuzzy hashes.
5. **Matching runs on new events only.** Adding an indicator does not search past events; use
   the rule's "Test on past events" or Log Explorer for a retro-hunt.
6. **Feed indicators are unverified until an analyst reviews them**, and the built-in rule
   includes unverified indicators with confidence ≥ 50 so that leads are not missed. A match is
   a lead to investigate, not proof of compromise. Tune with the rule definition
   (`min_confidence`, `include_unverified`).
7. **Feeds are plain-text lists or CSV over https.** STIX/TAXII and MISP are not supported yet.
   Only add feeds you are licensed to use; no feed is configured by default.
8. **Feed URL checks resolve the host before downloading** and refuse private, loopback and
   link-local addresses and redirects. The address could still change between the check and
   the download (DNS rebinding); run the server with outbound firewall rules if that matters.
   `SENTINEL_INTEL_FEED_ALLOW_INSECURE=true` disables these checks for a lab and is refused in
   production.
9. **Feeds are downloaded by the worker one after another** before each detection cycle; a slow
   feed (up to 30 s timeout) delays that cycle.
10. **Incident reports are Markdown.** PDF reports arrive with the reporting module (Phase 08).

## Phase 07

1. **A mapping describes intent, not effectiveness.** "Covered" means an enabled rule is
   designed to detect the technique. It does not measure whether the rule works on your data,
   your log sources, or against every variant of the technique. Validate rules with tests
   (for example "Test on past events") and with authorized adversary-emulation exercises.
2. **A mapped alert is not proof that a technique was used.** Alerts carry their rule's
   techniques as a lead. Only an analyst records techniques on an incident, with a confidence
   level (suspected, likely, confirmed).
3. **ATT&CK data is loaded manually** with `python -m app.cli attack-import` (or `--file` for
   offline servers). Sentinel does not update it automatically; re-run the import when MITRE
   publishes a new release. The framework data is shared by all organizations on the server
   (it is public reference data); mappings, coverage and incident techniques stay per
   organization.
4. **Only Enterprise ATT&CK is supported.** Mobile and ICS matrices are not imported.
5. **Version changes are not migrated automatically.** When a new release revokes or
   deprecates a technique that a rule or incident already uses, the existing mapping is kept
   as it was (history must not change), and the coverage view no longer counts it. The rule
   editor refuses revoked IDs and names the replacement, so analysts update mappings by hand.
6. **Partial coverage is a simple rule:** a technique is "partial" when it has no rule of its
   own but at least one of its sub-techniques does. Sub-techniques are not shown as separate
   matrix cells (they are listed in the technique details).
7. **Alert counts per technique** use the last 30 days and count an alert once for each
   technique of its rule at the time the alert was created.
8. **ATT&CK is © The MITRE Corporation** and is used under the ATT&CK Terms of Use; ATT&CK® is
   a registered trademark of MITRE. The test fixture contains a small, shortened subset of the
   official data for automated tests only.

## Phase 08

1. **No destructive or disruptive actions are automated.** Sentinel does not isolate hosts,
   block addresses, disable accounts or reset credentials. Those are manual tasks: a person
   approves them, another person performs them in the right tool (EDR console, firewall,
   identity provider) and records what was done. Sentinel cannot verify that the work happened.
2. **Separation of duties needs two people.** The person who starts a run cannot approve its
   steps. A one-person lab therefore needs a second account with the `response:approve`
   permission (for example a second administrator) to approve webhooks and disruptive tasks.
3. **Rollback covers Sentinel changes only.** Only assignments are reversible. Comments,
   notifications, incidents and webhooks are not undone (comments and notes are immutable by
   design, and a webhook cannot be recalled). Manual tasks must be reversed by hand.
4. **Webhooks:** https only (unless the lab-only `SENTINEL_INTEL_FEED_ALLOW_INSECURE` setting is
   on), public addresses only, no redirects, 10 second timeout, one attempt, no retries. The
   address check happens before the request; a DNS answer that changes between check and
   connection (DNS rebinding) is not fully prevented. Payloads are JSON summaries; there is no
   request signing yet. Query strings (which may contain tokens) are stored in the database in
   clear text and masked only in API responses.
5. **Automatic playbooks** look at alerts from the last 24 hours (and never at alerts older
   than the playbook), at most 50 runs per worker cycle, and start once per alert. Suppressed
   alerts are skipped.
6. **Reports list at most 5,000 rows per section**; the file says when a list was cut. Reports
   are stored in PostgreSQL and kept until someone deletes them (no automatic retention yet).
   Periods are at most 366 days.
7. **PDF fonts are Latin-1 only.** Characters outside Latin-1 (for example Devanagari) are
   replaced with close equivalents or `?` in PDFs. CSV files keep the full text (UTF-8).
8. **CSV formula protection:** cells that start with `=`, `+`, `-`, `@`, tab or carriage return
   get a leading `'` so spreadsheet programs do not run them as formulas.
9. **Compliance evidence is orientation, not certification.** The compliance report points
   Sentinel data to ISO/IEC 27001:2022 Annex A topics. It does not state that any control is met
   and is not an audit result or a certification. Your organization decides which controls
   apply.
10. **Schedules run in UTC** (daily at midnight, weekly on Monday, monthly on the 1st) for the
    previous full period. Reports are not e-mailed; they appear in the Reports list.

## Phase 09

1. **Static analysis is not a security assessment.** `bandit`, the dependency audits and the
   secret scan find known patterns only. Two `bandit` findings were reviewed and marked
   (`# nosec B310`): the ATT&CK download (https to MITRE's fixed host) and `ship` (http or https
   checked first).
2. **The production start-up check** looks for the known development values (`sentinel_dev`,
   `CHANGE_ME`, `es_dev_password`); it cannot judge the strength of a password you chose.
3. **Container images are not scanned for operating-system vulnerabilities** in CI (no image
   scanner yet); base images are pinned to minor versions and rebuilt on each release.
