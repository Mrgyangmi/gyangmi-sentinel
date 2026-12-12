# Getting Started (macOS and Linux)

This guide takes you from a clean machine to a running, tested Gyangmi Sentinel backend.
Commands are for macOS (Apple Silicon or Intel) with notes for Linux.

## 1. Hardware

| Phase | Minimum | Recommended |
|---|---|---|
| Phase 01 (PostgreSQL + API) | 2 CPU, 4 GB RAM, 5 GB disk | 4 CPU, 8 GB RAM |
| Phase 02+ (adds Elasticsearch, Redis) | 4 CPU, 8 GB RAM, 30 GB disk | 4+ CPU, 16 GB RAM, SSD |

## 2. Install tools (one time)

```bash
# Homebrew (skip if `brew --version` already works)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

brew install python@3.13 postgresql@16 git
brew install --cask docker        # Docker Desktop; open it once from Applications
```

Check:

```bash
python3.13 --version     # Python 3.13.x
git --version
docker --version
```

## 3. Get the code

From GitHub (once the repository is published):

```bash
git clone https://github.com/Mrgyangmi/gyangmi-sentinel.git
cd gyangmi-sentinel
```

Or from a zip archive:

```bash
cd ~/Projects            # any folder you like
unzip ~/Downloads/gyangmi-sentinel.zip
cd gyangmi-sentinel
```

## 4. Option A — run everything with Docker (easiest)

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # copy the output
open -e .env      # macOS TextEdit; on Linux use: nano .env
```

In `.env` change:

- `POSTGRES_PASSWORD=` → a strong password
- the same password inside `SENTINEL_DATABASE_URL=` (after `sentinel:` and before `@postgres`)
- `SENTINEL_SECRET_KEY=` → the random value you copied

Start and create the first admin:

```bash
docker compose up -d --build
docker compose ps                       # both services should say "healthy"
curl http://localhost:8000/health       # {"status":"ok",...}
curl http://localhost:8000/ready        # {"status":"ready",...}

docker compose exec backend python -m app.cli bootstrap \
  --org-name "Gyangmi Lab" --org-slug gyangmi-lab \
  --email admin@example.com --name "Lab Admin"
# You will be asked for a password: 12+ chars with upper, lower, digit and symbol.
```

Open the web app at <http://localhost:8080> and sign in with organization `gyangmi-lab`,
your admin email and password.

Or use the API directly: open <http://localhost:8000/docs>, use **POST /api/v1/auth/login** with
`{"organization": "gyangmi-lab", "email": "admin@example.com", "password": "..."}`,
copy the `access_token`, click **Authorize**, paste it, and try **GET /api/v1/auth/me**.

Stop: `docker compose down` (keeps data) · Reset everything: `docker compose down -v`.

Note: Compose publishes PostgreSQL on host port **5433** (not 5432) so it does not clash with a
PostgreSQL you may already run locally.

## 5. Option B — run the tests on your Mac (no Docker needed)

```bash
brew services start postgresql@16
export PATH="$(brew --prefix postgresql@16)/bin:$PATH"

# Create a database user and a test database (one time)
psql postgres -c "CREATE USER sentinel WITH PASSWORD 'sentinel_dev' CREATEDB;"
createdb -O sentinel sentinel_test
createdb -O sentinel sentinel

cd backend
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

export SENTINEL_TEST_DATABASE_URL=postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel_test
ruff check . && ruff format --check .
pytest -v
```

Expected: `44 passed`. If anything fails, copy the full output into the project chat.

Run the API locally (without Docker):

```bash
export SENTINEL_DATABASE_URL=postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel
alembic upgrade head
python -m app.cli bootstrap --org-name "Gyangmi Lab" --org-slug gyangmi-lab \
  --email admin@example.com --name "Lab Admin"
uvicorn app.main:app --reload
```

## 6. Option C — run the frontend in development mode

Keep the backend from step 5 running (`uvicorn app.main:app --reload`) in one terminal.
In a **second** terminal:

```bash
brew install node@22                 # one time; skip if `node --version` shows v22+
cd frontend
cp .env.example .env.local           # optional: pre-fills the organization on the login page
npm install
npm run lint && npm run typecheck && npm test     # expected: 10 tests passed
npm run dev
```

Open <http://localhost:5173> and sign in.

End-to-end tests (real browser + real backend; the backend must be running and the admin
created with the bootstrap command):

```bash
npx playwright install chromium      # one time
E2E_ORG=gyangmi-lab E2E_ADMIN_EMAIL=admin@example.com E2E_ADMIN_PASSWORD='your-admin-password' \
  npm run test:e2e                   # expected: 4 passed
```

## 7. Publish to GitHub (after your local tests pass)

1. Create an **empty** repository named `gyangmi-sentinel` at <https://github.com/new>
   (do not add a README or licence there).
2. Then:

```bash
cd gyangmi-sentinel
git status                 # make sure .env is NOT listed
git remote add origin https://github.com/Mrgyangmi/gyangmi-sentinel.git
git push -u origin main
```

GitHub Actions will run lint, tests, dependency audit and a Docker build automatically.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `port is already allocated` | Another program uses 8000 or 5433. Stop it or change the left side of `ports:` in `docker-compose.yml`. |
| `connection refused` to PostgreSQL in tests | `brew services start postgresql@16`, then check `pg_isready`. |
| `role "sentinel" does not exist` | Run the `CREATE USER` command in step 5. |
| `SENTINEL_SECRET_KEY must be at least 32 characters` | Generate one with the `secrets.token_urlsafe(48)` command. |
| Frontend shows "Request failed" on login | The backend is not running on port 8000, or `SENTINEL_API_URL` points elsewhere. |
| E2E test "rejects wrong credentials" passes but others fail | Check `E2E_ADMIN_EMAIL` / `E2E_ADMIN_PASSWORD` match the bootstrap admin. |
| Login returns `mfa_required` | The user enabled MFA; send `totp_code` from the authenticator app. |
