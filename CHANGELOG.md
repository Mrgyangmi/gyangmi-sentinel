# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/);
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added — Phase 01 (Project Foundation)
- Technical blueprint: specification, system architecture, database design, implementation plan.
- FastAPI backend skeleton with settings, structured errors, request IDs, security headers,
  `/health` and `/ready`.
- PostgreSQL schema and first Alembic migration: organizations, users, roles, permissions,
  role/user associations, user sessions, login history, audit logs.
- Authentication: Argon2id hashing, password policy, account lockout, JWT access tokens bound to
  server-side sessions, rotating refresh tokens with reuse detection, logout, password change.
- TOTP multi-factor authentication (setup, enable, disable, login enforcement).
- RBAC with permission catalogue and built-in Admin, Analyst and Viewer roles.
- Users API: list/search/filter/paginate, create, update, deactivate, role assignment, unlock,
  session listing and revocation; login history and audit log APIs.
- Bootstrap CLI for the first organization and admin.
- 44 automated tests against real PostgreSQL (verified on Linux and macOS); Ruff lint.

### Added — Phase 01b (Frontend foundation)
- React 19 + TypeScript + Vite + Tailwind CSS 4 + TanStack Query application.
- Login with MFA step; in-memory access token with automatic refresh; sign-out.
- Responsive sidebar with all 15 pages; unbuilt modules clearly labelled "Planned for Phase X".
- User Management page (search, filters, pagination, create, roles, deactivate, unlock,
  revoke sessions, login history, audit log) and System Settings (MFA and password).
- Login page remembers the last organization (owner feedback).
- 11 Vitest unit tests and 4 Playwright end-to-end tests against the real backend.
- Frontend Dockerfile (nginx, unprivileged, security headers, `/api` proxy) and Compose service.
- CI jobs for frontend checks and end-to-end tests.

### Fixed
- Nested `<label>` elements in the role picker (found by the end-to-end test).
- Test warnings: switched test client dependency to httpx2; set Alembic `path_separator`.
- Dockerfile, Docker Compose (PostgreSQL + backend), GitHub Actions CI.
