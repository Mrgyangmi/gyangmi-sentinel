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

### Fixed
- Test warnings: switched test client dependency to httpx2; set Alembic `path_separator`.
- Dockerfile, Docker Compose (PostgreSQL + backend), GitHub Actions CI.
