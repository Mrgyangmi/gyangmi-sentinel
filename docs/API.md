# API Reference (Phases 01–02)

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
`storage_unavailable`, `search_unavailable`, `internal_error`. A missing, wrong or disabled source key returns 401
`unauthorized` without saying which.
