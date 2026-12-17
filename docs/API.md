# API Reference (Phases 01–06)

Interactive OpenAPI docs: `http://localhost:8000/docs` (disabled when
`SENTINEL_ENVIRONMENT=production`). Machine-readable schema: `/openapi.json`.

## Conventions

- Base path `/api/v1`. JSON only. Timestamps are ISO 8601 UTC.
- Auth: `Authorization: Bearer <access_token>`.
- Pagination: `?page=1&page_size=25` (max 200) → `{"items", "total", "page", "page_size"}`.
- Errors: `{"error": "<code>", "message": "...", "details": [...]|null, "request_id": "..."}`.
- Every response carries `X-Request-ID`.

## Endpoints

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/health` | public | Liveness |
| GET | `/ready` | public | Readiness (database, Elasticsearch, Redis when configured) |
| POST | `/api/v1/auth/login` | public, rate limited | Login (organization, email, password, totp_code?) |
| POST | `/api/v1/auth/refresh` | public, rate limited | Rotate refresh token |
| POST | `/api/v1/auth/logout` | authenticated | Revoke current session |
| GET | `/api/v1/auth/me` | authenticated | Current user, roles, permissions |
| POST | `/api/v1/auth/password` | authenticated | Change own password (revokes other sessions) |
| POST | `/api/v1/auth/mfa/setup` | authenticated | Generate TOTP secret + otpauth URI |
| POST | `/api/v1/auth/mfa/enable` | authenticated | Confirm TOTP code, enable MFA |
| POST | `/api/v1/auth/mfa/disable` | authenticated | Disable MFA (password + code) |
| GET | `/api/v1/users` | `users:read` | List; `search`, `is_active`, `role` filters |
| POST | `/api/v1/users` | `users:write` | Create user with roles |
| GET | `/api/v1/users/{id}` | `users:read` | Get user |
| PATCH | `/api/v1/users/{id}` | `users:write` | Update name, roles, active state |
| POST | `/api/v1/users/{id}/unlock` | `users:write` | Clear lockout |
| GET | `/api/v1/users/{id}/sessions` | `users:read` | List sessions |
| DELETE | `/api/v1/users/{id}/sessions` | `sessions:revoke` | Revoke all sessions |
| GET | `/api/v1/users/login-history` | `users:read` | Login attempts; `user_id` filter |
| GET | `/api/v1/roles` | `roles:read` | Roles and their permissions |
| GET | `/api/v1/audit-logs` | `audit:read` | Audit trail; `action`, `actor_user_id`, `since`, `until` |
| POST | `/api/v1/events/ingest` | header `X-Sentinel-Source-Key`, 600 req/min per source | Submit events (see below); returns 202 |
| GET | `/api/v1/events` | `events:read` | Search; cursor pagination (`size` ≤ 200, `cursor`) |
| GET | `/api/v1/events/stats` | `events:read` | Histogram and top values for the same filters |
| GET | `/api/v1/events/{event_id}` | `events:read` | One event (64-hex id) |
| GET | `/api/v1/logs/sources` | `sources:read` | List log sources |
| POST | `/api/v1/logs/sources` | `sources:write` | Create source; the ingest key is returned **once** |
| PATCH | `/api/v1/logs/sources/{id}` | `sources:write` | Rename, describe, enable/disable, retention days |
| POST | `/api/v1/logs/sources/{id}/rotate-key` | `sources:write` | New key; the old key stops working at once |
| GET | `/api/v1/logs/sources/{id}/integrity` | `sources:read` | Verify the batch hash chain |
| POST | `/api/v1/logs/sources/{id}/retention` | `sources:write` | Delete events older than the source's retention |
| GET | `/api/v1/logs/batches` | `sources:read` | Ingestion batches (accepted, duplicates, failed) |
| GET | `/api/v1/logs/failures` | `sources:read` | Rejected events with reason and redacted excerpt; `reason` filter |

## Detection rules, alerts, suppressions, notifications (Phase 03)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/rules` | `rules:read` | List rules (`q`, `enabled`, `rule_type`, `severity`) |
| POST | `/api/v1/rules` | `rules:write` | Create a rule (validated definition) |
| GET | `/api/v1/rules/fields` | `rules:read` | Fields that rules may use, with their types |
| POST | `/api/v1/rules/test` | `rules:read` | Dry run of a definition on past events (max 31 days); creates no alerts |
| POST | `/api/v1/rules/seed-defaults` | `rules:write` | Add built-in rules that are missing |
| GET / PATCH | `/api/v1/rules/{id}` | `rules:read` / `rules:write` | Read or change a rule; content changes create a new version |
| GET | `/api/v1/rules/{id}/versions` | `rules:read` | Version history |
| POST | `/api/v1/rules/{id}/versions/{v}/restore` | `rules:write` | Restore an old version as a new version |
| GET | `/api/v1/rules/{id}/executions` | `rules:read` | Recent worker runs (kept 7 days) |
| GET | `/api/v1/alerts` | `alerts:read` | List (`status` repeatable, `severity` repeatable, `rule_id`, `assignee`=`me`/`none`/id, `q`, `synthetic`, paging) |
| GET | `/api/v1/alerts/stats` | `alerts:read` | Open counts by severity and status |
| GET | `/api/v1/alerts/assignees` | `alerts:read` | Users who can be assigned (have `alerts:write`) |
| GET | `/api/v1/alerts/{id}` | `alerts:read` | Details with timeline |
| GET | `/api/v1/alerts/{id}/events` | `alerts:read` + `events:read` | Evidence events |
| POST | `/api/v1/alerts/{id}/acknowledge` | `alerts:write` | Acknowledge (assigns to you if unassigned) |
| POST | `/api/v1/alerts/{id}/resolve` | `alerts:write` | `resolution`: true_positive, false_positive, benign, duplicate; `comment` required for false_positive/benign |
| POST | `/api/v1/alerts/{id}/reopen` | `alerts:write` | Reopen |
| POST | `/api/v1/alerts/{id}/assign` | `alerts:write` | Assign or unassign |
| POST | `/api/v1/alerts/{id}/comments` | `alerts:write` | Add a comment |
| POST | `/api/v1/alerts/{id}/suppress` | `alerts:write` + `rules:write` | Suppress similar alerts (same group values) |
| GET / POST | `/api/v1/suppressions` | `alerts:read` / `rules:write` | List or create suppressions |
| DELETE | `/api/v1/suppressions/{id}` | `rules:write` | Deactivate a suppression |
| GET | `/api/v1/notifications` | signed in | Your notifications and unread count |
| POST | `/api/v1/notifications/{id}/read`, `/api/v1/notifications/read-all` | signed in | Mark as read |

An alert is an indicator that needs review, not proof of an attack. Alerts from events labelled
`synthetic` carry `synthetic: true`.

## Security Overview (Phase 04)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/dashboard/overview?range=24h\|7d\|30d` | signed in | Summary of events, alerts, rules, collection and system health |

Sections the caller may not read are returned as `null`: `events` needs `events:read`, `alerts`
needs `alerts:read`, `rules` needs `rules:read`, `collection` needs `sources:read`. `system`
(database, Elasticsearch, Redis, detection worker heartbeat) is always included. If
Elasticsearch fails, `events` is `null` and `unavailable` lists `"events"`; other sections are
still returned.

## Endpoints and network (Phase 05)

Agent API (authenticated with the `X-Sentinel-Agent-Key` header, not a user token):

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/agents/enroll` | `{token, hostname, inventory}` → `{endpoint_id, agent_key, policy}` (201). Token is single use by default; 20/min per IP |
| POST | `/api/v1/agents/heartbeat` | `{inventory, metrics, dropped_events}` → `{server_time, policy}`; marks the endpoint online |
| POST | `/api/v1/agents/events` | `{events: [...]}`, at most 1000; `fields.kind` is `log` (with `log_type`, `path`), `fim` or `process`. `host` is always set by the server. 600/min per endpoint |

User API:

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/endpoints?state=online|offline|revoked&q=` | endpoints:read |
| GET | `/api/v1/endpoints/summary` | endpoints:read |
| GET / PATCH | `/api/v1/endpoints/{id}` (display_name, tags) | endpoints:read / endpoints:write |
| POST | `/api/v1/endpoints/{id}/revoke` `{reason}` | endpoints:write |
| GET / POST | `/api/v1/endpoints/enrollment-tokens` `{name, expires_in_hours, max_uses}` (token shown once) | endpoints:write |
| DELETE | `/api/v1/endpoints/enrollment-tokens/{id}` | endpoints:write |
| GET / PUT | `/api/v1/endpoints/policy` | endpoints:read / endpoints:write |
| GET | `/api/v1/network/overview?range=1h|24h|7d|30d` | network:read |

The Security Overview adds `endpoints` (endpoints:read) and `network` (network:read) sections.
Every request body is limited to the larger of the ingest limit and the base64 evidence limit,
plus 64 KiB (`413 payload_too_large`).

## Incidents (Phase 06)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/incidents` | incidents:read | List; `status` (repeatable), `severity`, `assignee=me|none`, `q` (title or `INC-n`) |
| GET | `/api/v1/incidents/stats` | incidents:read | Active by severity, by status, unassigned, mean time to resolve |
| GET | `/api/v1/incidents/assignees` | incidents:read | Users who can manage incidents |
| POST | `/api/v1/incidents` | incidents:write (+ alerts:read to link alerts) | `{title, description, classification, severity?, assignee_id?, alert_ids[]}` |
| GET / PATCH | `/api/v1/incidents/{id}` | incidents:read / incidents:write | Detail (alerts, notes, evidence with custody, allowed transitions); change title, description, classification, severity, assignee |
| POST | `/api/v1/incidents/{id}/status` | incidents:write | `{status, summary}`; summary (≥ 10 characters) required to resolve |
| POST | `/api/v1/incidents/{id}/alerts` | incidents:write, alerts:read | `{alert_ids[]}` → `{added}` |
| DELETE | `/api/v1/incidents/{id}/alerts/{alert_id}` | incidents:write | Body `{reason}` |
| POST | `/api/v1/incidents/{id}/notes` | incidents:write | `{body}`; notes cannot be edited |
| POST | `/api/v1/incidents/{id}/evidence/file` | incidents:write | `{name, description, content_type?, content_base64, sha256?}` (≤ 4 MB; a supplied sha256 must match) |
| POST | `/api/v1/incidents/{id}/evidence/event` | incidents:write, events:read | `{event_id, description}`: snapshot of the event as JSON |
| POST | `/api/v1/incidents/{id}/evidence/alert` | incidents:write, alerts:read | `{alert_id, description}` |
| POST | `/api/v1/incidents/{id}/evidence/{evidence_id}/verify` | incidents:read | Recompute SHA-256; recorded in custody |
| GET | `/api/v1/incidents/{id}/evidence/{evidence_id}/download` | incidents:read | Always `application/octet-stream` attachment; headers `X-Evidence-SHA256`, `X-Evidence-Hash-Matches`; recorded in custody |
| GET | `/api/v1/incidents/{id}/timeline` | incidents:read | Analyst/system actions and observed alert activity, oldest first |
| GET | `/api/v1/incidents/{id}/report.md` | incidents:read | Markdown report |

Alert detail (`GET /api/v1/alerts/{id}`) includes `incidents` (id, ref, title, status) when the
caller has `incidents:read`.

## Threat intelligence (Phase 06)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/intel/indicators` | intel:read | List; `type`, `status`, `state=active|expired|hit`, `q`, `feed_id` |
| POST | `/api/v1/intel/indicators` | intel:write | `{type, value, confidence, category, status: unverified|confirmed, description, tags[], expires_in_days, source_name?}` |
| POST | `/api/v1/intel/indicators/import` | intel:write | `{text, format: text|csv, type?, confidence, category, source_name, expires_in_days}` → `{added, refreshed, skipped, errors}` |
| GET / PATCH / DELETE | `/api/v1/intel/indicators/{id}` | intel:read / intel:write | PATCH: confidence, category, description, tags, expires_in_days. DELETE: manual indicators only |
| POST | `/api/v1/intel/indicators/{id}/review` | intel:write | `{status, note}`; note required for `false_positive` |
| GET | `/api/v1/intel/lookup?value=` | intel:read | Recognized type, normalized value, matching indicators |
| GET | `/api/v1/intel/stats` | intel:read | Totals, by type and status, feeds failing |
| GET / POST | `/api/v1/intel/feeds` | intel:read / intel:write | `{name, url (https), format, default_type?, default_confidence, default_category, interval_hours, ttl_days, is_enabled}` |
| PATCH / DELETE | `/api/v1/intel/feeds/{id}` | intel:write | Deleting a feed deletes its indicators |
| POST | `/api/v1/intel/feeds/{id}/refresh` | intel:write | Download now → `{ok, added, refreshed, skipped, error}` |

Indicator types: `ipv4`, `ipv6`, `domain`, `url`, `sha256`, `sha1`, `md5`. Values are
refanged (`hxxp`, `[.]`) and normalized (lower-case domains and hashes, compressed IPv6).
The `indicator_match` rule compares: IPs with `source.ip`, `destination.ip`, `host.ip`;
domains with `dns.question.name`, `url.domain`, `tls.client.server_name`; URLs with
`url.full`, `url.original`; hashes with `file.hash.*` and `process.hash.sha256`.
Rule definition: `{"type": "indicator_match", "indicator_types": [...], "min_confidence": 50,
"include_unverified": true}`. Alerts group by `sentinel.indicator`.

## MITRE ATT&CK (Phase 07)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/mitre/status` | mitre:read | Loaded release (version, source, SHA-256), import history, platforms, import command |
| GET | `/api/v1/mitre/tactics` | mitre:read | Tactics in matrix order |
| GET | `/api/v1/mitre/techniques` | mitre:read | Paged; `q` (name, or ID prefix such as `T1110`), `tactic` (shortname), `platform`, `subtechniques=true|false`. Revoked and deprecated techniques are left out |
| GET | `/api/v1/mitre/techniques/{id}` | mitre:read | Details, sub-techniques, this organization's mapped rules (enabled or not), alerts in 30 days |
| GET | `/api/v1/mitre/coverage` | mitre:read + rules:read | Matrix: per tactic, techniques with `state` (`covered`, `partial`, `none`), enabled/total rules, alerts in 30 days; `platform` filter |
| GET | `/api/v1/mitre/gaps` | mitre:read + rules:read | Techniques with no enabled rule; `platform`, `tactic` filters; `rules_disabled` counts mapped but disabled rules |
| GET | `/api/v1/mitre/navigator-layer` | mitre:read + rules:read | ATT&CK Navigator layer (format 4.5) of enabled-rule coverage; `platform` filter |
| GET | `/api/v1/rules/{id}/attack` | rules:read + mitre:read | The rule's techniques with names |
| PUT | `/api/v1/rules/{id}/attack` | rules:read + mitre:write | `{technique_ids: [...]}` replaces the mapping (max 50). Unknown, revoked (the message names the replacement) and deprecated IDs are refused. Audited |
| POST | `/api/v1/incidents/{id}/attack` | incidents:write + mitre:read | `{technique_id, confidence: suspected|likely|confirmed, note}` → incident detail |
| DELETE | `/api/v1/incidents/{id}/attack/{technique_id}` | incidents:write | Remove a recorded technique → incident detail |

Rules (`RuleOut`) and alerts include `attack_techniques` (IDs). An alert's list is a snapshot of
its rule's mapping when the alert was created. Incident detail includes `techniques`. The
Security Overview includes a `mitre` section (callers with `mitre:read` and `rules:read`).
Until ATT&CK is loaded, framework endpoints return 400 `attack_not_loaded` with the import
command. The framework is loaded with the CLI, not the API:
`python -m app.cli attack-import [--version 20.1 | --file enterprise-attack.json | --file -]`.

## Response workflows (Phase 08)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/response/actions` | response:read | Action catalogue: what each action does, approval rule, whether it can be rolled back, parameters |
| GET | `/api/v1/response/playbooks` | response:read | Playbooks (webhook URLs shown without their query string) |
| POST | `/api/v1/response/playbooks` | response:read + response:approve | `{name, description, trigger: manual|alert, trigger_min_severity, trigger_rule_id, steps[1..20], is_enabled}`. Each step: `{action, name, params, continue_on_error, require_approval}`. Invalid steps return 400 `invalid_step`. Audited |
| GET/PATCH/DELETE | `/api/v1/response/playbooks/{id}` | read / + response:approve | Update bumps `version`; a masked webhook URL sent back unchanged keeps the stored URL. A playbook with unfinished runs cannot be deleted (409) |
| GET | `/api/v1/response/stats` | response:read | `{awaiting_approval, waiting_manual}` |
| GET | `/api/v1/response/executions` | response:read | Paged; `status` (repeatable), `target_id` |
| POST | `/api/v1/response/executions` | response:request + alerts:write or incidents:write | `{playbook_id, target_type: alert|incident, target_id, reason}` → run detail |
| GET | `/api/v1/response/executions/{id}` | response:read | Run with steps, decisions, outputs and `can_approve` |
| POST | `/api/v1/response/executions/{id}/approve` · `/reject` | response:approve | `{reason}` (3+ characters). The requester cannot decide on their own run (403) |
| POST | `/api/v1/response/executions/{id}/steps/{position}/complete` | response:request | `{note}` records that a person did a manual task |
| POST | `/api/v1/response/executions/{id}/cancel` · `/rollback` | response:request | `{reason}`; rollback reverts reversible steps (assignments) of a finished run |

Actions: `notify`, `add_comment`, `assign`, `create_incident`, `webhook`, `manual_task`.
Sentinel never performs disruptive actions itself; they are manual tasks.

## Reports (Phase 08)

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/reports/types` | reports:read | Report types with the permissions each needs and `allowed` for the caller |
| GET | `/api/v1/reports` | reports:read | Paged list (only types the caller may read) |
| POST | `/api/v1/reports` | reports:read + reports:write + the type's permissions | `{report_type, format: pdf|csv, period_start, period_end}` (default: last 7 days; at most 366 days; times need a time zone) |
| GET | `/api/v1/reports/{id}` · `/download` | reports:read + the type's permissions | Metadata; the download sends the file with `X-Report-SHA256`. Downloads are audited |
| DELETE | `/api/v1/reports/{id}` | reports:write | Delete a report (audited) |
| GET/POST | `/api/v1/reports/schedules` | reports:read / reports:write | `{name, report_type, format, frequency: daily|weekly|monthly, is_enabled}` |
| PATCH/DELETE | `/api/v1/reports/schedules/{id}` | reports:write | Change or remove a schedule |

Report types: `security_summary`, `alerts`, `incidents`, `user_activity`, `audit`, `endpoints`,
`threat_intel`, `mitre`, `retention`, `response`, `compliance`. The Security Overview includes a
`response` section for callers with `response:read`.

## Event search filters

`start`, `end` (ISO 8601), `q` (text, quoted phrases allowed), `dataset`, `category`,
`outcome` (`success`/`failure`/`unknown`), `action`, `host`, `user`, `source_ip` (IP or CIDR),
`source_id`, `origin` (`real`/`synthetic`).

## Ingest format

Body is one JSON object, a JSON array, `{"events": [...]}`, or NDJSON. Each event:
`{"message": "<raw line>", "timestamp"?: "...", "host"?: "...", "fields"?: {...}, "labels"?: {...}}`.
Fluent Bit's `log` key is accepted as `message`. `labels.synthetic = "true"` marks test data.
Limits: 1000 events and 5 MB per request, 32 KB per message. Re-sent events are counted as
`duplicates`, not stored twice. Events that cannot be parsed are listed under
`/logs/failures`, never dropped silently. Returns 503 `storage_unavailable` if Elasticsearch
is down, so collectors retry.

## Error codes

`unauthorized`, `invalid_credentials`, `account_locked`, `mfa_required`, `mfa_invalid`,
`forbidden`, `not_found`, `conflict`, `validation_error`, `weak_password`, `unknown_role`,
`last_admin`, `self_deactivation`, `rate_limited`, `payload_too_large`, `invalid_cursor`, `invalid_query`,
`storage_unavailable`, `search_unavailable`, `summary_required`, `note_required`,
`invalid_indicator`, `invalid_feed_url`, `feed_indicator`, `invalid_base64`, `hash_mismatch`,
`evidence_too_large`, `empty_file`, `attack_not_loaded`, `unknown_technique`,
`revoked_technique`, `deprecated_technique`, `internal_error`. A missing, wrong or disabled source key returns 401
`unauthorized` without saying which.
