# Deployment Guide

This guide explains how to run Gyangmi Sentinel on a server you control, and what to check
before you rely on it. Read [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) first.

> **Status:** v1.0.0 is feature complete and tested in a lab (see
> [TEST_RESULTS.md](TEST_RESULTS.md)). It has **not** been validated in production: no
> independent security assessment, no long-running load test, no high-availability setup.
> Treat a first deployment as a pilot on systems you own or are authorized to monitor.

## 1. What runs where

| Service | Image | Port (host) | Data |
|---|---|---|---|
| postgres | `postgres:16-alpine` | 127.0.0.1:5433 | users, rules, alerts, incidents, evidence, reports (volume `postgres_data`) |
| elasticsearch | `elasticsearch:9.3.3` | 127.0.0.1:9200 | security events (volume `es_data`) |
| redis | `redis:8.2-alpine` | 127.0.0.1:6379 | shared rate limits, short-lived state |
| backend | built from `backend/` | 127.0.0.1:8000 | none (read-only root filesystem) |
| worker | same image as backend | none | none |
| frontend | built from `frontend/` (nginx, non-root) | 127.0.0.1:8080 | none |

All ports are bound to `127.0.0.1`. Users reach Sentinel through a TLS reverse proxy that you
put in front of port 8080 (section 4). Do not publish PostgreSQL, Elasticsearch, Redis or the
backend port to the network.

## 2. Server requirements

- Linux server (x86-64 or ARM64) with Docker Engine 27+ and the Compose plugin.
- Pilot size: 4 CPU, 16 GB RAM, SSD. Elasticsearch needs at least 4 GB of heap for real use
  (`ES_HEAP=4g`) and `vm.max_map_count=262144` on the host
  (`sudo sysctl -w vm.max_map_count=262144`, and add it to `/etc/sysctl.conf`).
- Disk: plan for your event volume × retention. Measure your own volume for a week first.
- A DNS name and a TLS certificate for it.

## 3. Install

```bash
git clone https://github.com/Mrgyangmi/gyangmi-sentinel.git
cd gyangmi-sentinel
cp .env.example .env
chmod 600 .env
```

Edit `.env`:

| Variable | Production value |
|---|---|
| `SENTINEL_ENVIRONMENT` | `production` |
| `SENTINEL_DEBUG` | `false` |
| `POSTGRES_PASSWORD` and the password inside `SENTINEL_DATABASE_URL` | the same long random value |
| `ELASTIC_PASSWORD` and `SENTINEL_ELASTICSEARCH_PASSWORD` | the same long random value |
| `SENTINEL_SECRET_KEY` | `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `SENTINEL_REDIS_URL` | `redis://redis:6379/0` |
| `SENTINEL_CORS_ORIGINS` | `["https://siem.example.org"]` (your DNS name) |
| `SENTINEL_PUBLIC_BASE_URL` | `https://siem.example.org` |
| `ES_HEAP` | `4g` or more |
| `SENTINEL_SMTP_*` | optional, for e-mail notifications |

With `SENTINEL_ENVIRONMENT=production` the backend and the worker **refuse to start** when
the secret key, database password or Elasticsearch password is still a development value,
when debug is on, when Redis is missing, when CORS allows `*`, or when the lab-only
`SENTINEL_INTEL_FEED_ALLOW_INSECURE` is on.

Start and create the first administrator:

```bash
docker compose up -d --build
docker compose ps                     # all services "healthy" (worker has no health check)
docker compose exec backend python -m app.cli bootstrap \
  --org-name "Your Organization" --org-slug your-org \
  --email admin@example.org --name "Security Admin"
docker compose exec backend python -m app.cli attack-import   # official MITRE ATT&CK data
```

The bootstrap command asks for the password (hidden). Sign in, then turn on MFA for every
administrator under **System Settings**.

## 4. TLS reverse proxy

Terminate TLS in front of port 8080. Example with Caddy (automatic certificates):

```
siem.example.org {
    reverse_proxy 127.0.0.1:8080
    header Strict-Transport-Security "max-age=31536000"
}
```

Or nginx: `proxy_pass http://127.0.0.1:8080;` with `proxy_set_header X-Forwarded-For
$proxy_add_x_forwarded_for;` and an HSTS header. The frontend container already sends CSP,
`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy`.
Agents and log shippers then use `https://siem.example.org` (no `--allow-http`).

## 5. Connect data sources

- **Log sources:** Log Explorer → Sources → Add log source. Copy the key once; ship with
  `python -m app.cli ship --url https://siem.example.org/api/v1/events/ingest FILE`
  or a Fluent Bit HTTP output (see GETTING_STARTED.md).
- **Endpoints:** Endpoint Inventory → create an enrollment token, then on each Linux host
  `sudo gyangmi-agent enroll --server https://siem.example.org --token gse_...` and install the systemd
  unit `agent/packaging/gyangmi-agent.service` (see agent/README.md).
- **Network sensors:** ship Zeek and Suricata JSON logs from a network you are authorized to
  monitor (source types `zeek` and `suricata`).

## 6. Backups and restore

PostgreSQL holds everything except events. Back it up daily and copy the file off the server:

```bash
docker compose exec -T postgres pg_dump -U sentinel -Fc sentinel > sentinel-$(date +%F).dump
# restore into an empty database:
docker compose exec -T postgres pg_restore -U sentinel -d sentinel --clean < sentinel-2026-12-17.dump
```

Events: register an Elasticsearch snapshot repository (shared filesystem or S3) and schedule
snapshots with snapshot lifecycle management. Test a restore before you rely on backups.

Keep `.env` (secret key, passwords) in a password manager: without the secret key, MFA
secrets and sessions cannot be read.

## 7. Upgrades

```bash
docker compose exec -T postgres pg_dump -U sentinel -Fc sentinel > before-upgrade.dump
git pull
docker compose up -d --build          # the backend applies database migrations on start
docker compose logs backend | grep -i -E "alembic|error"
```

Read CHANGELOG.md before each upgrade. Downgrades need the backup.

## 8. Monitoring Sentinel itself

- `GET /health` (process) and `GET /ready` (database, Elasticsearch, Redis) on the backend.
- The Security Overview shows system health, the worker's last run, silent log sources and
  failing rules.
- `docker compose logs -f backend worker` (JSON logs; send them to your log platform).
- Watch disk usage of the `es_data` and `postgres_data` volumes.

## 9. Production checklist

Tick every line before you call a deployment more than a pilot.

**Configuration**
- [ ] `SENTINEL_ENVIRONMENT=production`; the backend starts without a production-safety error.
- [ ] All passwords and the secret key are unique random values; `.env` has mode 600 and is not
      in Git.
- [ ] Only the reverse proxy is reachable from the network; ports 5433, 9200, 6379, 8000 and
      8080 are not reachable from other hosts (check with `ss -tlnp` and from another machine).
- [ ] TLS with a valid certificate and HSTS; HTTP redirects to HTTPS.
- [ ] Host firewall enabled; SSH by key only; automatic security updates for the host OS.
- [ ] `vm.max_map_count=262144` and enough Elasticsearch heap.

**Access**
- [ ] MFA enabled for every administrator and approver.
- [ ] At least two people hold `response:approve` (separation of duties needs two people).
- [ ] The bootstrap administrator is a named person; no shared accounts.
- [ ] Roles reviewed: analysts and viewers have only what they need.

**Data and legal**
- [ ] Every log source, endpoint and network sensor belongs to systems you own or are
      authorized in writing to monitor.
- [ ] Retention per source matches your policy and local law (personal data in logs).
- [ ] Threat feeds are ones you are licensed to use.
- [ ] Synthetic and test data removed or clearly labelled (`labels.synthetic=true`).

**Operations**
- [ ] Daily PostgreSQL backup copied off the server; Elasticsearch snapshots; a restore was
      tested.
- [ ] Someone watches the Security Overview health panel and the worker logs.
- [ ] Detection rules reviewed and tested on your own data ("Test on past events").
- [ ] Response playbooks reviewed: webhooks point to systems you control; manual tasks name the
      tool and the responsible team.
- [ ] Upgrade procedure tested on a copy.

**Validation still recommended before production**
- [ ] Independent security assessment (penetration test) of your deployment.
- [ ] Load test with your expected event rate (`backend/scripts/benchmark.py` gives a first
      number; see TEST_RESULTS.md for the lab result).
- [ ] Review of [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) against your requirements.
