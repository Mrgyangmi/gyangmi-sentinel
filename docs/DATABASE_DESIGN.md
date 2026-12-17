# Gyangmi Sentinel — Database Design

PostgreSQL 16 stores business records and audit data. Elasticsearch stores high-volume
security event documents. This document is the source of truth for the relational schema;
Alembic migrations implement it phase by phase.

## 1. Conventions

- Primary keys: `id UUID` (generated in the application, `uuid4`).
- Tenant column: `organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`
  on every tenant-owned table, first column of the main composite indexes.
- Timestamps: `created_at`, `updated_at` as `timestamptz` in UTC.
- Enumerations: stored as `varchar` with `CHECK` constraints (easier migrations than PG enums).
- Soft state: `is_active` booleans rather than deletes for users, rules, and indicators.
- Naming: snake_case, plural table names, explicit constraint names (`uq_`, `ix_`, `fk_`, `ck_`).
- Secrets: passwords as Argon2id hashes; refresh tokens and enrollment tokens as SHA-256 hashes;
  TOTP secrets encrypted at rest (Fernet, key from environment) — see Known Limitations for status.
- Database roles: `sentinel_app` (DML only) for the API, `sentinel_migrator` (DDL) for Alembic.

## 2. Entity relationship overview

```mermaid
erDiagram
    organizations ||--o{ users : has
    organizations ||--o{ roles : defines
    roles }o--o{ permissions : role_permissions
    users }o--o{ roles : user_roles
    users ||--o{ user_sessions : opens
    users ||--o{ login_history : records
    organizations ||--o{ audit_logs : records
    organizations ||--o{ endpoints : owns
    endpoints ||--o{ agent_enrollments : enrolled_by
    organizations ||--o{ detection_rules : owns
    detection_rules ||--o{ detection_rule_versions : versions
    detection_rules ||--o{ detection_executions : runs
    detection_rules ||--o{ suppression_rules : silences
    detection_rules ||--o{ alerts : raises
    alerts ||--o{ alert_history : timeline
    users ||--o{ notifications : receives
    incidents }o--o{ alerts : incident_alerts
    incidents ||--o{ incident_notes : has
    incidents ||--o{ evidence_records : has
    threat_feed_sources ||--o{ threat_indicators : provides
    attack_techniques ||--o{ rule_attack_mappings : mapped
    detection_rules ||--o{ rule_attack_mappings : mapped
    response_playbooks ||--o{ response_approvals : requires
    response_approvals ||--o{ response_executions : authorizes
    organizations ||--o{ report_jobs : schedules
```

## 3. Phase 01 tables (implemented)

### organizations
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| name | varchar(200) | not null |
| slug | varchar(63) | unique, `^[a-z0-9-]+$` |
| is_active | boolean | default true |
| created_at / updated_at | timestamptz | |

### users
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| organization_id | uuid FK | tenant |
| email | varchar(320) | stored lower-case; unique per organization (`uq_users_org_email`) |
| full_name | varchar(200) | |
| password_hash | varchar(255) | Argon2id |
| is_active | boolean | deactivation revokes access |
| mfa_enabled | boolean | |
| mfa_secret | varchar(255) null | TOTP secret (base32) |
| failed_login_count | integer | resets on success |
| locked_until | timestamptz null | temporary lockout |
| last_login_at | timestamptz null | |
| password_changed_at | timestamptz | |
| created_at / updated_at | timestamptz | |

### roles
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| organization_id | uuid FK | tenant |
| name | varchar(64) | unique per organization |
| description | varchar(255) | |
| is_system | boolean | built-in roles (admin, analyst, viewer) cannot be deleted |

### permissions
Global catalogue (not tenant-scoped).
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| code | varchar(64) unique | e.g. `users:write` |
| description | varchar(255) | |

### role_permissions, user_roles
Association tables with composite primary keys `(role_id, permission_id)` and `(user_id, role_id)`,
both `ON DELETE CASCADE`.

### user_sessions
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | appears in the JWT `sid` claim |
| organization_id | uuid FK | |
| user_id | uuid FK | |
| refresh_token_hash | varchar(64) unique | SHA-256 hex of the opaque refresh token |
| ip_address | varchar(45) | |
| user_agent | varchar(512) | |
| created_at | timestamptz | |
| last_used_at | timestamptz | |
| expires_at | timestamptz | |
| revoked_at | timestamptz null | set on logout, password change, deactivation |

Index: `(user_id, revoked_at)`.

### login_history
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| organization_id | uuid FK null | null when the organization could not be resolved |
| user_id | uuid FK null | null for unknown emails |
| email | varchar(320) | as attempted (lower-case) |
| success | boolean | |
| failure_reason | varchar(64) null | `invalid_credentials`, `locked`, `mfa_required`, `mfa_invalid`, `inactive` |
| ip_address / user_agent | | |
| created_at | timestamptz | indexed `(organization_id, created_at)` |

### audit_logs
Append-only; the application role has no `UPDATE`/`DELETE` grant in production.
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | |
| organization_id | uuid FK | |
| actor_user_id | uuid FK null | null for system actions |
| action | varchar(64) | e.g. `user.create`, `auth.login`, `session.revoke` |
| target_type | varchar(64) | e.g. `user` |
| target_id | varchar(64) null | |
| details | jsonb | redacted context |
| ip_address | varchar(45) null | |
| created_at | timestamptz | indexed `(organization_id, created_at)` |

## 3b. Phase 02 tables (implemented, migration 0002)

All rows carry `organization_id` (tenant) and `id` (UUID). Events themselves live in
Elasticsearch; PostgreSQL keeps sources, batch records and failures.

| Table | Columns | Rules |
|---|---|---|
| log_sources | name, source_type, description, api_key_prefix, api_key_hash (SHA-256, unique), is_active, retention_days, last_seen_at, events_accepted_total, last_chain_hash, created_by | name unique per org; source_type in (linux_auth, linux_syslog, windows_security, json_app, firewall, postgresql); retention 1–3650 days. Retention lives here (the planned separate `retention_policies` table was not needed). |
| security_events_metadata | source_id, received_at, status (stored/partial/rejected), received, accepted, duplicates, failed, first/last_event_at, processing_ms, content_sha256, previous_chain_hash, chain_hash | one row per ingest request; `content_sha256` = SHA-256 of the batch's raw-line hashes; `chain_hash = sha256(previous_chain_hash:content_sha256)` makes removal or edits detectable |
| ingestion_failures | source_id, batch_id, position, reason, detail, raw_excerpt (redacted, ≤ 2000 chars), received_at | nothing rejected is dropped silently |

Permissions added: `sources:read` (admin, analyst, viewer) and `sources:write` (admin).

## 3c. Phase 03 tables (implemented, migration 0003)

| Table | Columns | Rules |
|---|---|---|
| detection_rules | name, description, rule_type, severity, risk_score, definition (JSONB), is_enabled, current_version, builtin_key, last_checkpoint, last_run_at, last_run_status, last_error, created_by | name unique per org; builtin_key unique per org (built-in rules seeded once); rule_type in (match, threshold, sequence, new_value); severity in (low, medium, high, critical); risk 0–100 |
| detection_rule_versions | rule_id, version, name, description, severity, risk_score, definition, change_note, created_by | (rule_id, version) unique; a snapshot is written for every content change; restore creates a new version |
| detection_executions | rule_id, rule_version, started_at, finished_at, window_start, window_end, status (ok/error), events_scanned, matches, alerts_created, error | pruned after 7 days |
| suppression_rules | rule_id (null = all rules), conditions (JSONB, CIDR allowed for IP fields), reason, expires_at, is_active, created_by | reason required; deactivated, never deleted |
| alerts | rule_id, rule_version, title, severity, risk_score, status (new/acknowledged/resolved/suppressed), resolution (true_positive/false_positive/benign/duplicate), dedup_key, group_values, match_count, event_count, evidence_event_ids (≤ 200), first_seen, last_seen, assignee_id, suppression_id, acknowledged_at, resolved_at, escalated_at, synthetic | partial unique index `uq_alerts_open_dedup` on (organization_id, dedup_key) while status is new/acknowledged/suppressed: repeats merge into the open alert; `dedup_key = sha256(rule_id|group values)` |
| alert_history | alert_id, actor_user_id (null = system), kind, from_status, to_status, comment, details | append-only timeline (created, merged, acknowledged, assigned, comment, resolved, reopened, suppressed, escalated) |
| notifications | user_id, kind, title, body, link, read_at | in-app; e-mail is sent in addition when SMTP is configured |

The planned `alert_assignments` table was replaced by `alerts.assignee_id` plus `alert_history`
entries. Rule permissions (`rules:read/write`, `alerts:read/write`) already existed from Phase 01.

## 3d. Phase 05 tables (implemented, migration 0004)

| Table | Columns | Rules |
|---|---|---|
| agent_enrollment_tokens | name, token_prefix, token_hash, expires_at, max_uses, uses, revoked_at, created_by | token stored as SHA-256 only; state is active/used/expired/revoked |
| endpoints | hostname, display_name, os_family, os_name, os_version, kernel_version, architecture, agent_version, ip_addresses (JSONB), last_remote_ip, boot_time, metrics (JSONB), tags, status (active/revoked), is_online, last_seen_at, went_offline_at, key_prefix, key_hash, log_source_id (unique), enrollment_token_id, enrolled_at, dropped_events, revoked_at | agent key stored as SHA-256 only; one `agent` log source per endpoint, created at enrollment; the revoke reason is kept in the audit log |
| agent_policies | version, heartbeat_seconds, offline_after_seconds, log_files (JSONB), fim_paths (JSONB), fim_interval_seconds, process_interval_seconds, updated_by | one per organization, created with defaults on first use; version increases on every change |

`log_sources.source_type` now also allows `zeek`, `suricata` and `agent` (agent sources cannot be
created by hand and never get a source key). Zeek and Suricata sensors are ordinary log sources,
so the planned `network_sensors` table was not needed.

## 3e. Phase 06 tables (implemented, migration 0005)

| Table | Columns | Rules |
|---|---|---|
| incidents | number (unique per org), title, description, classification, severity, status, assignee_id, created_by, opened_at, contained_at, resolved_at, closed_at, resolution_summary | numbers assigned under a row lock on the organization; status and classification checked by constraints |
| incident_alerts | incident_id, alert_id (composite primary key), linked_by, linked_at | an alert may belong to several incidents; both sides must be in the same organization (checked by the service) |
| incident_notes | incident_id, author_id, body, created_at | immutable (no update API) |
| incident_history | incident_id, actor_user_id, kind, summary, details (JSONB), created_at | every change (status, assignment, links, notes, evidence) |
| incident_evidence | incident_id, kind (file/event/alert), name, description, content_type, size, sha256, source_ref, content (bytea, deferred), collected_by, collected_at | SHA-256 computed by the server at collection |
| evidence_custody | evidence_id, actor_user_id, action (collected/downloaded/verified), sha256, hash_matches, ip_address, created_at | append-only chain-of-custody log |
| threat_feeds | name (unique per org), url, format (text/csv), default_type, default_confidence, default_category, interval_hours, ttl_days, is_enabled, last_fetch_at, last_success_at, last_error, last_count, created_by | https only (SSRF checks in the service) |
| threat_indicators | type, value, source_key (`manual` or `feed:<id>`), feed_id (cascade), source_name, confidence 0–100, category, status (unverified/confirmed/false_positive), description, tags (JSONB), first_seen, last_seen, expires_at, hit_count, last_hit_at, reviewed_by, reviewed_at, review_note, created_by | unique (organization, type, value, source_key); re-imports refresh `last_seen` and never overwrite an analyst's review |

`detection_rules.rule_type` now also allows `indicator_match`. The planned
`incident_timeline` table was not needed: the timeline is built from `incident_history` and the
linked alerts' first and last seen times.

## 3f. Phase 07 tables (implemented, migration 0006)

| Table | Columns | Rules |
|---|---|---|
| attack_versions | domain (`enterprise-attack`), version, source, stix_sha256, released_at, tactic_count, technique_count, is_current | unique (domain, version); one current version. Global reference data (no organization) |
| attack_tactics | version_id (cascade), external_id (TA0006), shortname, name, description, url, position | matrix order from the STIX matrix object |
| attack_techniques | version_id (cascade), external_id (T1110 / T1110.001), name, description, url, parent_id, is_subtechnique, tactics (JSONB shortnames), platforms (JSONB), revoked, revoked_by, deprecated, modified | revoked/deprecated kept so old mappings stay explainable |
| rule_techniques | organization_id, rule_id (cascade), technique_id, source (builtin/analyst), mapped_by, created_at | primary key (rule_id, technique_id) |
| incident_techniques | organization_id, incident_id (cascade), technique_id, confidence (suspected/likely/confirmed), note, mapped_by, created_at | primary key (incident_id, technique_id); recorded by analysts only |

`alerts.attack_techniques` (JSONB list, default `[]`) is a snapshot of the rule's mapping when
the alert was created. Technique IDs are stored as strings (not foreign keys) so that mappings
and history survive a framework update; validation happens in the service against the current
version. Importing a new release replaces the previous release's tactic and technique rows and
keeps its `attack_versions` row for history. The migration's data step maps existing built-in
rules (verified on the Docker database: 18 mappings for 13 rules).

## 3g. Phase 08 tables (implemented, migration 0007)

| Table | Columns | Rules |
|---|---|---|
| response_playbooks | organization_id, name, description, trigger (manual/alert), trigger_min_severity, trigger_rule_id (SET NULL), steps (JSONB), is_enabled, version, created_by, timestamps | name unique per org; steps validated by the service (1–20, six actions); version bumps on every change |
| response_executions | organization_id, playbook_id (SET NULL), playbook_name, playbook_version, target_type (alert/incident), target_id, target_label, mode (manual/automatic), status, reason, requested_by, created_at, finished_at | statuses: running, awaiting_approval, waiting_manual, completed, failed, rejected, cancelled, rolled_back; partial unique index (playbook_id, target_id) WHERE mode = 'automatic' so a trigger runs once per alert |
| response_step_runs | execution_id (cascade), position, action, name, params (snapshot), requires_approval, continue_on_error, status, decided_by, decided_at, decision_reason, completed_by, output (JSONB), rollback (JSONB), error, started_at, finished_at | unique (execution_id, position); the steps are a snapshot, so later playbook edits do not change a run |
| reports | organization_id, report_type, title, format (pdf/csv), period_start, period_end, status (completed/failed), error, size, sha256, row_count, content (bytea, loaded only for download), requested_by, schedule_id (SET NULL), created_at | a failed report is kept with its error |
| report_schedules | organization_id, name, report_type, format, frequency (daily/weekly/monthly), is_enabled, next_run_at, last_run_at, last_error, created_by, timestamps | name unique per org |

The planned `response_approvals` table became the decision columns on `response_step_runs`
(an approval belongs to one step). The planned `tickets` table was not needed: tickets are
created through an approved webhook step whose response is kept in the step output. Report
files are stored in `reports.content` instead of a file URI. The planned `compliance_evidence`
table was not needed: the compliance report is built from live data each time it is generated
and labelled as evidence, not certification.

## 5. Elasticsearch event schema (implemented in Phase 02)

Index pattern `sentinel-events-<org_slug>-YYYY.MM.DD`, ECS-aligned:

```json
{
  "@timestamp": "2026-12-12T11:00:00Z",
  "event": {"id": "sha256…", "kind": "event", "category": ["authentication"],
            "type": ["start"], "outcome": "failure", "dataset": "linux_auth",
            "ingested": "2026-12-12T11:00:01Z", "dataset_origin": "real|synthetic"},
  "observer": {"source_id": "uuid", "source_name": "lab-web-01 auth", "batch_id": "uuid"},
  "organization": {"id": "uuid"},
  "host": {"name": "lab-web-01", "ip": ["10.0.0.5"], "os": {"family": "linux"}},
  "source": {"ip": "203.0.113.10", "port": 51234},
  "user": {"name": "alice"},
  "process": {"name": "sshd", "pid": 1234},
  "message": "Failed password for alice from 203.0.113.10",
  "log": {"original": "<redacted raw line>", "original_sha256": "…"}
}
```

`event.id = sha256(org_id | source_id | sha256(raw))`, written with `op_type=create`, so a
re-sent line is reported as a duplicate instead of stored twice. Secrets such as
`password=`, tokens and API keys are redacted before storage.

## 6. Integrity, transactions, and permissions

- Service functions run in one transaction per request (`session.begin()`); audit rows are
  written in the same transaction as the change they describe.
- Foreign keys use `ON DELETE CASCADE` only from the tenant root and association tables;
  security records (alerts, incidents, audit) use `RESTRICT`.
- Production grants: `GRANT SELECT, INSERT ON audit_logs TO sentinel_app;` (no update/delete).
