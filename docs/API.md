# API Reference (Phase 01)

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
| GET | `/ready` | public | Readiness (database) |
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

## Error codes

`unauthorized`, `invalid_credentials`, `account_locked`, `mfa_required`, `mfa_invalid`,
`forbidden`, `not_found`, `conflict`, `validation_error`, `weak_password`, `unknown_role`,
`last_admin`, `self_deactivation`, `rate_limited`, `internal_error`.
