# Mac ma Gyangmi Sentinel v1.0.0 test garne guide (Nepali)

Yo guide le Phase 03 dekhi Phase 09 samma ko sabai kaam tapai ko Mac ma ekai choti test
garna sikaucha. Sabai command copy-paste garna milne gari lekhiyeko cha. Euta step sakiyepachi
matra arko step garnu hos. Kunai step ma error aayo bhane, Terminal ko pura output copy garera
project chat ma pathaunu hos.

Lagne samaya: pahilo choti 1.5 dekhi 2.5 ghanta (Docker build ra download ko lagi).

Yo guide le maan ko kura:

- Project folder: `~/Documents/Program/Gyangmi Sentinel/gyangmi-sentinel` (Phase 01–02 ma
  yahi thau ma thiyo)
- Homebrew, Python 3.14, PostgreSQL 16 (Homebrew), Docker Desktop pahile nai install cha
- Organization `gyangmi-lab` ra tapai ko admin account Phase 02 ma banisakeko cha

Sabai test data synthetic (nakkali) ho. Aafno ya permission bhayeko system matra monitor garnu hos.

---

## Step 0. Docker Desktop tayar parne

1. Docker Desktop kholnu hos (Applications → Docker).
2. Docker Desktop → Settings → Resources → Memory lai kam se kam **6 GB** banaunu hos,
   ani **Apply & restart** thichnu hos.
3. Terminal ma check garnu hos:

```bash
docker --version
docker compose version
```

Dubai ma version number aaunu parcha.

---

## Step 1. Naya code rakhne (purano folder backup garera)

Project chat ma attach gareko `gyangmi-sentinel.zip` file download garnu hos. Yo
`~/Downloads/gyangmi-sentinel.zip` ma huncha.

Purano stack banda garne ra purano folder ko naam badalne (data mettaudaina):

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel"
docker compose down
cd ~/"Documents/Program/Gyangmi Sentinel"
mv gyangmi-sentinel gyangmi-sentinel-phase02
unzip -q ~/Downloads/gyangmi-sentinel.zip
cd gyangmi-sentinel
git log --oneline | head -3
```

Sabai bhanda mathi ko line ma `Phase 09` dekhinu parcha.

Purano `.env` (password haru) naya folder ma copy garne, ani test ko lagi chahine settings thapne:

```bash
cp ../gyangmi-sentinel-phase02/.env .env
cat >> .env <<'EOF'

# Added for the v1.0.0 Mac test (lab only)
SENTINEL_DETECTION_INTERVAL_SECONDS=30
SENTINEL_PUBLIC_BASE_URL=http://localhost:8080
# Browser tests sign in many times per minute; production keeps the default of 10.
SENTINEL_AUTH_RATE_LIMIT_REQUESTS=30
EOF
chmod 600 .env
git status --short
```

`git status --short` le kehi pani dekhaunu hunna (`.env` Git ma jaadaina).

---

## Step 2. Docker stack build garera chalaune

```bash
docker compose up -d --build
```

Pahilo choti 10–20 minute lagna sakcha (naya Python packages `fpdf2`, `fonttools`, `pillow` pani
install huncha). Sakiyepachi:

```bash
docker compose ps
curl http://localhost:8000/health
curl http://localhost:8000/ready
docker compose logs backend | grep -i "running upgrade"
```

Ke dekhinu parcha:

- `postgres`, `elasticsearch`, `redis`, `backend`, `frontend` → **healthy**; `worker` → **running**
- `/health` → `{"status":"ok",...}`, `/ready` → `{"status":"ready",...}`
- `Running upgrade 0002 -> 0003` dekhi `0006 -> 0007` samma (database naya version ma gayo)

Elasticsearch "starting" mai atkiyo bhane 1–2 minute parkhanu hos, ani feri `docker compose ps`.

---

## Step 3. Detection rules ra MITRE ATT&CK data load garne

Tapai ko organization Phase 02 ma baneko ho, tyasaile built-in rules thapnu parcha:

```bash
docker compose exec backend python -m app.cli seed-rules
```

Dekhinu parcha: `gyangmi-lab: added 18 built-in detection rule(s)` (pahile nai thapeko bhaye 0).

MITRE ATT&CK ko official data (MITRE ko GitHub bata 50 MB jati download):

```bash
docker compose exec backend python -m app.cli attack-import
```

Dekhinu parcha: `Loaded ATT&CK Enterprise v...: 15 tactics, ...` (version naya pani huna sakcha).

---

## Step 4. Browser ma haat le check garne (15–20 minute)

<http://localhost:8080> kholera organization `gyangmi-lab`, aafno admin email, password ra MFA
code le login garnu hos. Tala ko list herdai jaanu hos:

1. **Security Overview** khulcha; tala bayan ma `v1.0.0` lekheko cha.
2. **Log Explorer → Sources** ma `lab linux auth` jasto source chaina bhane **Add log source**
   (type `linux_auth`) banaunu hos ra key **Copy** garnu hos. Ani Terminal ma:

   ```bash
   docker compose exec backend python -m app.cli ship --synthetic samples/linux_auth.log
   ```

   Key maagda Cmd+V garera Enter thichnu hos (key dekhidaina). Dekhinu parcha:
   `accepted=14` (pahile pathaisakeko bhaye `duplicates=14`).
3. 1 minute pachi **Alerts Center** ma alert aaucha (time range **Last 30 days** ya
   **Last 365 days** chunnu hos). Euta alert kholnu hos: **MITRE ATT&CK** section ra **Response**
   section dekhinu parcha.
4. **Detection Rules** ma 18 rules; **MITRE ATT&CK** page ma matrix (hariyo = covered).
5. **Incident Center → New incident** le euta incident banaunu hos. Incident page ma
   **Response playbooks** panel dekhinu parcha.
6. **Response Workflows → Playbooks → New playbook**: naam `Mac test playbook`, **Add step** ma
   `Manual task` thapera **Save playbook**. Tyo step ma `needs approval` lekheko huncha (kinaki
   host isolate jasta kaam manche le garne ho, Sentinel le aafai gardaina).
7. Incident page ma gaera tyo playbook **Run playbook** garnu hos. "Waiting for approval…
   nobody can approve their own request" dekhinu parcha. Yo sahi ho: aafno request aafai approve
   garna mildaina (separation of duties). Arko admin bhaye matra approve huncha. **Cancel run** le
   banda garna sakinchha.
8. **Reports**: Report `Security summary`, Format `PDF`, **Generate**, ani **Download**. PDF
   khulnu parcha. `Compliance evidence` chunda "not a certification" bhanne pahelo suchana
   dekhinu parcha.
9. **Endpoint Inventory**, **Network Monitoring**, **Threat Intelligence** page haru error bina
   khulnu parcha.

---

## Step 5. Backend tests (206 tests)

Homebrew PostgreSQL chalaune (Docker ko PostgreSQL port 5433 ma cha, test le 5432 ko Homebrew
wala use garcha):

```bash
brew services start postgresql@16
export PATH="$(brew --prefix postgresql@16)/bin:$PATH"
pg_isready
```

`accepting connections` dekhinu parcha. (`sentinel` user ra `sentinel_test` database Phase 01 mai
baneko cha.)

Naya folder ma Python environment banaune ra test chalaune:

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel/backend"
python3.14 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export SENTINEL_TEST_DATABASE_URL=postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel_test
export SENTINEL_TEST_ELASTICSEARCH_PASSWORD="$(grep '^ELASTIC_PASSWORD=' ../.env | cut -d= -f2-)"
export SENTINEL_REQUIRE_ES=1 SENTINEL_REQUIRE_REDIS=1
ruff check . && ruff format --check .
pytest -q
```

Dekhinu parcha: `206 passed`. (Test le aafnai `sentinel-test-events-*` index ra Redis database 15
matra use garcha, tapai ko lab data chhuuna.) `python3.14` bhetiyena bhane `python3.13` lekhnu hos.

---

## Step 6. Frontend unit tests (32 tests)

Naya Terminal window kholnu hos:

```bash
brew install node@22
export PATH="$(brew --prefix node@22)/bin:$PATH"
node --version
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel/frontend"
npm ci
npm run lint && npm run typecheck && npm test
```

`node --version` ma `v22...` aaunu parcha. Antya ma `Tests  32 passed` dekhinu parcha.

---

## Step 7. Browser end-to-end tests (20 tests, Docker stack ma)

Yo test le real browser chalaera login, alert, incident, playbook, report sabai aafai garcha.
Tapai ko admin ma MFA on bhayekole, test ko lagi **chuttai organization** `e2e-lab` ra MFA nabhayeko
test admin banaune (tapai ko `gyangmi-lab` ko data chhuuna):

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel"
docker compose exec backend python -m app.cli bootstrap \
  --org-name "E2E Lab" --org-slug e2e-lab \
  --email e2e-admin@gyangmi.example.com --name "E2E Admin" \
  --password 'Mac!E2e-Passw0rd-2026'
```

Dekhinu parcha: `Created admin e2e-admin@gyangmi.example.com in organization 'e2e-lab'.` ra
`Added 18 built-in detection rules.` (Yo password local test ko lagi matra ho. Dosro choti chalauda
"already exists" aayo bhane thik cha, aagadi badhnu hos.)

Step 6 ko Terminal ma (Node 22 bhayeko):

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel/frontend"
npx playwright install chromium
docker exec gyangmi-sentinel-redis-1 redis-cli FLUSHDB
E2E_BASE_URL=http://localhost:8080 E2E_ORG=e2e-lab \
  E2E_ADMIN_EMAIL=e2e-admin@gyangmi.example.com E2E_ADMIN_PASSWORD='Mac!E2e-Passw0rd-2026' \
  npx playwright test
```

Dekhinu parcha: `20 passed` (3–5 minute). `FLUSHDB` le login rate-limit ko counter matra reset
garcha. Feri chalaunu paryo bhane `FLUSHDB` command pheri chalaunu hos.

---

## Step 8. Rust agent (endpoint monitoring)

Rust ek choti install garne (official installer; sakiyepachi Terminal band garera naya kholnu hos):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Naya Terminal ma:

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel/agent"
cargo --version
cargo test
cargo build --release
./target/release/gyangmi-agent --version
```

Dekhinu parcha: `test result: ok. 18 passed` ra `gyangmi-agent 1.0.0`.

Browser ma (`gyangmi-lab` ma login gareko) **Endpoint Inventory → Enrollment tokens → Create
enrollment token** thichnu hos. Page le duita line ko command dekhaucha (`sudo ... enroll ...
--allow-http` ra `sudo ... run`). Dubai line jasta ka tastai copy garera yahi `agent` folder bata
ek ek gari chalaunu hos. `sudo` le Mac ko login password magcha (type garda dekhidaina).

30 second bhitra Endpoint Inventory ma tapai ko Mac **online** dekhinu parcha (CPU, memory, disk
sahit). Ctrl+C le agent banda garnu hos. `--allow-http` yo local lab ko lagi matra ho.

---

## Step 9. Performance benchmark (optional, 1 minute)

```bash
cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel/backend"
source .venv/bin/activate
docker exec gyangmi-sentinel-redis-1 redis-cli FLUSHDB
SENTINEL_BENCH_PASSWORD='Mac!E2e-Passw0rd-2026' python scripts/benchmark.py \
  --url http://localhost:8080 --org e2e-lab --email e2e-admin@gyangmi.example.com --events 20000
```

`ingest: 20000 accepted ... events/s` ra `search: ... median ... ms` dekhaucha. Yo number project
chat ma pathaunu hos; TEST_RESULTS.md ma Mac ko result lekhinchha.

---

## Step 10. Result pathaune

Yo format ma project chat ma pathaunu hos:

```
Step 2 docker: ok / error
Step 3 seed-rules + attack-import: ok / error
Step 4 browser: ok / kun number ma samasya
Step 5 backend: ___ passed
Step 6 frontend: ___ passed
Step 7 e2e: ___ passed
Step 8 agent: ___ passed, online: ho / haina
Step 9 benchmark: ___ events/s, search ___ ms
```

Sabai pass bhayepachi matra GitHub ma upload garne (docs/GETTING_STARTED.md ko section 7).

## Samasya aayo bhane

| Samasya | Upaya |
|---|---|
| `port is already allocated` | Purano stack chaldai cha: `cd ~/"Documents/Program/Gyangmi Sentinel/gyangmi-sentinel-phase02" && docker compose down` |
| `elasticsearch` healthy hudaina | Docker Desktop memory 6 GB+ cha ki check, `docker compose logs elasticsearch --tail 30` pathaunu hos |
| `/ready` ma `"elasticsearch": "error"` | `.env` ma `ELASTIC_PASSWORD` ra `SENTINEL_ELASTICSEARCH_PASSWORD` eutai huna parcha |
| E2E ma "Too many requests" | `docker exec gyangmi-sentinel-redis-1 redis-cli FLUSHDB` chalaera feri test |
| E2E ma login fail | Step 7 ko bootstrap command sahi chaleko cha ki check |
| `role "sentinel" does not exist` | `psql postgres -c "CREATE USER sentinel WITH PASSWORD 'sentinel_dev' CREATEDB;"` ani `createdb -O sentinel sentinel_test` |
| `python3.14: command not found` | `python3.13 -m venv .venv` use garnu hos |
| `cargo: command not found` | Rust install pachi Terminal band garera naya kholnu hos |

Purano Phase 02 folder (`gyangmi-sentinel-phase02`) sabai test pass bhayepachi delete garna
sakinchha.
