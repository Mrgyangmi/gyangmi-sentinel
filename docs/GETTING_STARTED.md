# Getting Started (macOS and Linux)

This guide takes you from a clean machine to a running, tested Gyangmi Sentinel.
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

Use `unzip` in Terminal rather than double-clicking the zip: Finder renames the folder to
`gyangmi-sentinel 2` when one already exists. When updating, rename the old folder first
(`mv gyangmi-sentinel gyangmi-sentinel-old`) and copy your `.env` only if `.env.example` did not
change.

## 4. Option A — run everything with Docker (easiest)

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # copy the output
open -e .env      # macOS TextEdit; on Linux use: nano .env
```

In `.env` change:

- `POSTGRES_PASSWORD=` → a strong password
- the same password inside `SENTINEL_DATABASE_URL=` (after `sentinel:` and before `@postgres`)
- `ELASTIC_PASSWORD=` → another strong password
- the same value in `SENTINEL_ELASTICSEARCH_PASSWORD=`
- `SENTINEL_SECRET_KEY=` → the random value you copied

Updating from Phase 01? Your old `.env` does not have the Elasticsearch and Redis lines. Copy
`.env.example` to `.env` again and fill in all values (you can reuse your old PostgreSQL password
and secret key).

Docker Desktop needs at least **6 GB of memory** for Elasticsearch: Docker Desktop → Settings →
Resources → Memory. `ES_HEAP=1g` in `.env` is enough for a lab.

Start and create the first admin:

```bash
docker compose up -d --build
docker compose ps                       # postgres, elasticsearch, redis, backend, frontend "healthy"; worker "running"
curl http://localhost:8000/health       # {"status":"ok",...}
curl http://localhost:8000/ready        # {"status":"ready",...}

docker compose exec backend python -m app.cli bootstrap \
  --org-name "Gyangmi Lab" --org-slug gyangmi-lab \
  --email admin@example.com --name "Lab Admin"
# You will be asked for a password: 12+ chars with upper, lower, digit and symbol.
# It also adds the 17 built-in detection rules.
```

The `worker` service runs the detection rules every 30 seconds. Check it with
`docker compose logs worker --tail 20`. If an organization has no rules (for example one created
before Phase 03), run `docker compose exec backend python -m app.cli seed-rules`
or click **Detection Rules → Add missing built-in rules**.

Load MITRE ATT&CK once (about 50 MB download from MITRE's GitHub repository; it shows which
attack techniques your rules cover):

```bash
docker compose exec backend python -m app.cli attack-import
# Loaded ATT&CK Enterprise v20.1: 15 tactics, 706 techniques and sub-techniques (sha256 …).
```

Run it again when MITRE publishes a new release. Without internet access on the server,
download `enterprise-attack.json` from <https://github.com/mitre-attack/attack-stix-data> on
another computer and pass it in:
`docker compose exec -T backend python -m app.cli attack-import --file - < enterprise-attack.json`.

Open the web app at <http://localhost:8080> and sign in with organization `gyangmi-lab`,
your admin email and password. You land on **Security Overview**; every number there comes from
your own events, alerts, rules and sources (all zeros until you send logs).

Or use the API directly: open <http://localhost:8000/docs>, use **POST /api/v1/auth/login** with
`{"organization": "gyangmi-lab", "email": "admin@example.com", "password": "..."}`,
copy the `access_token`, click **Authorize**, paste it, and try **GET /api/v1/auth/me**.

### Send the synthetic sample logs (lab only)

1. In the web app open **Log Explorer → Sources → Add log source**. Name it `lab linux auth`,
   type `linux_auth`, then **Create source**. Click **Copy** next to the key; it is shown only
   once (if you lose it, use **Rotate key**).
2. In a terminal, from the project folder (no key on the command line):

```bash
docker compose exec backend python -m app.cli ship --synthetic samples/linux_auth.log
# Source key (input hidden):   ← paste the key with Cmd+V, press Enter (nothing is shown)
# expected: accepted=14 duplicates=0 failed=0
```

Repeat with a new source for each file and type: `linux_syslog.log` (linux_syslog),
`windows_security.ndjson` (windows_security), `app.ndjson` (json_app), `firewall.log` (firewall),
`postgresql.log` (postgresql). The samples are dated 12 December 2026, so choose
**Last 30 days** or **Last 365 days** in the time range if you run this later. Events sent with
`--synthetic` show a yellow **synthetic** badge. Only send logs from systems you own or are
authorized to monitor.

About 40 seconds after shipping, open **Alerts Center**: the samples raise alerts such as
"Repeated authentication failures from one source" and "Security audit log cleared". Each alert
is an indicator to review, not proof of an attack. Open one, click **Acknowledge**, add a comment,
then **Resolve…**. Choosing *False positive* or *Benign* asks you to explain why.

Network samples: create a source of type `zeek` and ship `samples/zeek.log`, and one of type
`suricata` and ship `samples/suricata_eve.log` (both synthetic, documentation IP ranges only).
Then open **Network Monitoring** with **Last 30 days**.

### Run the endpoint agent (lab)

The agent is a Rust program. Install Rust once (official installer, then open a new terminal):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Build it from the project folder:

```bash
cd agent
cargo build --release
```

In the web app open **Endpoint Inventory → Enrollment tokens → Create enrollment token**. The
page shows the token once together with the exact commands, for example:

```bash
./target/release/gyangmi-agent enroll --server http://localhost:8080 --token gse_... --allow-http
./target/release/gyangmi-agent run
```

`--allow-http` is only for this local lab (the key would travel unencrypted on a real network).
Leave `run` going; within 30 seconds the machine shows as **online** in Endpoint Inventory with
its CPU, memory and disk. Stop it with Ctrl+C. Only install the agent on machines you own or are
authorized to monitor. On macOS the agent reports processes, file integrity and metrics; most
macOS system logs are not plain files (see KNOWN_LIMITATIONS.md). Linux servers use `sudo` and
the systemd unit in `agent/packaging/`.

E-mail notifications are optional: set the `SENTINEL_SMTP_*` lines in `.env` (see
`.env.example`) and run `docker compose up -d` again. Without them you still get in-app
notifications (bell icon) for high and critical alerts.

Stop: `docker compose down` (keeps data) · Reset everything: `docker compose down -v`.

Note: Compose publishes PostgreSQL on host port **5433** (not 5432) so it does not clash with a
PostgreSQL you may already run locally.

## 5. Option B — run the tests on your Mac (no Docker needed)

Phase 02 tests also need Elasticsearch and Redis. Start just those two from Docker (they use
the passwords in your `.env`, see Option A):

```bash
docker compose up -d elasticsearch redis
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
export SENTINEL_TEST_ELASTICSEARCH_PASSWORD='the ELASTIC_PASSWORD from your .env'
export SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1
ruff check . && ruff format --check .
pytest -v
```

Expected: `189 passed`. Tests write only to `sentinel-test-events-*` indices and Redis database 15,
so they do not touch your lab data. If anything fails, copy the full output into the project chat.

Run the API locally (without Docker):

```bash
export SENTINEL_DATABASE_URL=postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel
export SENTINEL_ELASTICSEARCH_PASSWORD='the ELASTIC_PASSWORD from your .env'
export SENTINEL_REDIS_URL=redis://localhost:6379/0
alembic upgrade head
python -m app.cli bootstrap --org-name "Gyangmi Lab" --org-slug gyangmi-lab \
  --email admin@example.com --name "Lab Admin"
python -m app.cli attack-import      # one time: loads MITRE ATT&CK (needs internet)
uvicorn app.main:app --reload
# In a second terminal (same exports, same folder): the detection worker
python -m app.worker
```

## 6. Option C — run the frontend in development mode

Keep the backend from step 5 running (`uvicorn app.main:app --reload`) in one terminal.
In a **second** terminal:

```bash
brew install node@22                 # one time; skip if `node --version` shows v22+
cd frontend
cp .env.example .env.local           # optional: pre-fills the organization on the login page
npm install
npm run lint && npm run typecheck && npm test     # expected: 26 tests passed
npm run dev
```

Open <http://localhost:5173> and sign in.

End-to-end tests (real browser + real backend; the backend and the worker must be running, the
admin created with the bootstrap command, and ATT&CK loaded with `attack-import`):

```bash
npx playwright install chromium      # one time
E2E_ORG=gyangmi-lab E2E_ADMIN_EMAIL=admin@example.com E2E_ADMIN_PASSWORD='your-admin-password' \
  npm run test:e2e                   # expected: 16 passed
```

Sign-in is limited to 10 attempts per minute per IP. If you re-run the E2E tests at once and see
"Too many requests", wait one minute, or start the backend with
`SENTINEL_AUTH_RATE_LIMIT_REQUESTS=30` for local testing only.

```bash
# Ship sample logs to a locally running backend (key from Log Explorer → Sources):
cd backend && python -m app.cli ship --synthetic ../samples/linux_auth.log   # asks for the key
# Scripts can set SENTINEL_SOURCE_KEY instead of typing it.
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
| `elasticsearch` exits or stays "starting" | Give Docker Desktop more memory (6 GB+), check `docker compose logs elasticsearch`. |
| `/ready` shows `"elasticsearch": "error"` | `ELASTIC_PASSWORD` and `SENTINEL_ELASTICSEARCH_PASSWORD` in `.env` differ, or ES is still starting. After changing the password you must reset the ES volume: `docker compose down` then `docker volume rm gyangmi-sentinel_es_data`. |
| `ship` says `401` | Wrong or rotated source key, or the source is disabled. |
| Events not visible | Widen the time range (samples are dated 12 December 2026) or set Origin to "Real and synthetic". |
| Elasticsearch tests are "skipped" | Set `SENTINEL_REQUIRE_ES=1` to make a missing Elasticsearch fail loudly, and check the password variable. |
