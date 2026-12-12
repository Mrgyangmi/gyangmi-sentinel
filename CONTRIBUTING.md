# Contributing to Gyangmi Sentinel

Thank you for helping. This project values correctness, security and honest status reporting.

## Workflow

1. Open or pick an issue; keep changes small and focused.
2. Create a branch: `git checkout -b phase-02/ingest-api`.
3. Write code **and tests**. Tests use a real PostgreSQL database (see README).
4. Run before committing:
   ```bash
   cd backend
   ruff check . && ruff format --check .
   pytest
   ```
5. Use clear commit messages in the imperative mood, e.g. `Add refresh token rotation`.
6. Open a pull request describing what changed, how it was tested, and any limitations.
7. Update `docs/DEVELOPMENT_PROGRESS.md`, `docs/TEST_RESULTS.md` (only with results you actually
   ran) and `CHANGELOG.md`.

## Coding standards

- Python: type hints, Ruff lint and format (line length 100), thin routers, logic in `services/`.
- Every endpoint declares its permission with `require_permission(...)`.
- Every query on tenant data filters by `organization_id`.
- Database changes go through Alembic migrations, reviewed by hand.
- No secrets, real personal data or production logs in commits or tests.
- No mock data standing in for a real integration; label synthetic fixtures clearly.

## Code of conduct

Be respectful and constructive. Harassment is not tolerated.
