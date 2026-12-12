# Known Limitations

Honest list of what is not done or not yet hardened. Updated every phase.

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
3. **Threat-intelligence matching and file-integrity rules are not in this phase.** They arrive
   with Phases 05 and 06.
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
2. **Incident cards are not on the overview yet.** They are added with Phase 06.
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
