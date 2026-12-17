# Gyangmi Sentinel — System Architecture

## 1. High-level data flow

```mermaid
flowchart TD
    subgraph Sources["Data sources (authorized only)"]
        L[Linux syslog / journald / auth.log]
        W[Windows Event Logs]
        F[Firewall logs]
        Z[Zeek]
        S[Suricata EVE JSON]
        A[Applications / databases]
    end

    subgraph Collectors
        FB[Fluent Bit / ship CLI]
        RA[Rust agent]
    end

    subgraph Backend["Gyangmi Sentinel backend (Python / FastAPI)"]
        ING[Ingestion API<br/>/api/v1/events/ingest<br/>agent auth + validation]
        NORM[Normalizer<br/>ECS-aligned schema, UTC, dedup]
        DLQ[(Ingestion failures<br/>dead-letter)]
        DET[Detection engine workers]
        ALR[Alert service]
        INC[Incident service]
        TI[Threat intel service]
        MIT[MITRE service]
        RSP[Response service<br/>analyst approval]
        REP[Report service]
        API[REST API /api/v1/*]
    end

    ES[(Elasticsearch<br/>security events)]
    PG[(PostgreSQL<br/>business records + audit)]
    RD[(Redis<br/>queues, cache, rate limits)]
    UI[React dashboard]

    L & W & F & A --> FB
    Z & S --> FB
    L --> RA
    FB --> ING
    RA --> ING
    ING --> NORM
    NORM -->|valid| ES
    NORM -->|metadata| PG
    NORM -->|invalid| DLQ
    NORM --> RD
    RD --> DET
    DET -->|reads| ES
    DET --> ALR
    TI --> DET
    ALR --> INC
    ALR & INC --> MIT
    INC --> RSP
    ALR & INC & RSP --> PG
    REP --> PG
    REP --> ES
    API --> PG
    API --> ES
    UI <-->|HTTPS + JWT| API
```

## 2. Components

| Component | Responsibility | Phase |
|---|---|---|
| `backend/app/api` | Versioned REST routers (`/api/v1/...`), request/response schemas, dependencies (auth, permissions, pagination) | 01+ |
| `backend/app/core` | Settings, security primitives (hashing, tokens, TOTP), logging, error handling, security headers | 01 |
| `backend/app/db` | SQLAlchemy engine/session, declarative base, mixins (UUID PK, timestamps, tenant) | 01 |
| `backend/app/models` | ORM models (one file per domain) | 01+ |
| `backend/app/services` | Business logic; routers stay thin | 01+ |
| `backend/app/workers` | Background workers (ingestion consumers, detection scheduler, feeds, reports) | 02+ |
| `backend/alembic` | Database migrations | 01+ |
| `frontend/` | React + TypeScript + Tailwind SPA | 01b+ |
| `agent/` | Rust endpoint agent | 05 |
| `deploy/` | Collector configs (Fluent Bit, Zeek, Suricata), reverse proxy | 02+ |

## 3. Event pipeline design (Phase 02 preview)

1. **Receive.** Collectors post batches (NDJSON) to `/api/v1/events/ingest` with an
   agent credential. Request size and batch length are bounded.
2. **Validate.** Each event is validated with a Pydantic model. Invalid events are written to
   `ingestion_failures` (PostgreSQL) with the reason; nothing is silently dropped.
3. **Normalize.** Map source fields onto an ECS-aligned schema (`@timestamp`, `event.*`,
   `host.*`, `source.*`, `destination.*`, `user.*`, `process.*`, `file.*`, `network.*`).
   Convert timestamps to UTC. Redact secrets.
4. **Deduplicate.** `event.id = sha256(source + original timestamp + raw message)`; the ID is used
   as the Elasticsearch document `_id` with `op_type=create`, so replays are idempotent.
5. **Store.** Bulk index into `sentinel-events-<org>-<yyyy.mm.dd>` data streams/indices with
   retries and exponential backoff. Per-batch metadata goes to `security_events_metadata`.
6. **Detect.** The detection worker (`python -m app.worker`, Compose service `worker`) runs every
   30 seconds. Only one worker is active at a time (PostgreSQL advisory lock). For each enabled
   rule it reads events ingested since the rule's checkpoint (`event.ingested`), evaluates the
   window on `@timestamp` (match, threshold, sequence, new value), and creates or merges alerts in
   PostgreSQL with evidence (event IDs, group values, rule version). Suppressions, notifications
   and escalation run in the same cycle. (Implemented in Phase 03.)

### Endpoint agent path (Phase 05)

The Rust agent enrolls once with a one-time token (`POST /api/v1/agents/enroll`) and receives
its own key, stored hashed on the server and with 0600 permissions on the endpoint. It sends a
heartbeat (inventory, metrics) and receives the organization's agent policy in reply, then posts
log lines, file-integrity changes and new processes to `/api/v1/agents/events`. The server writes
them through the same pipeline under the endpoint's own `agent` log source and overwrites
`host` with the enrolled hostname, so an agent cannot report for another machine. The worker
marks endpoints offline when heartbeats stop and writes status events that rules can use. The
agent never executes commands from the server. Response playbooks (Phase 08) do not reach the
agent either: disruptive work is a manual task that a person performs after approval.

### Network sensors (Phase 05)

Zeek and Suricata run on a network the owner is authorized to monitor. Their JSON logs reach
the ingest API as `zeek` or `suricata` sources (upload with a source key, or tailed by the
agent). Only metadata is stored; packet payloads are not indexed.

### Incidents and threat intelligence (Phase 06)

Analysts group alerts into incidents (PostgreSQL). Every change writes an `incident_history`
row and an audit log entry. Evidence (uploaded files, event snapshots from Elasticsearch,
alert snapshots) is hashed with SHA-256 by the server at collection and stored with the
incident; every download and verification appends to `evidence_custody`, recording whether the
stored content still matches its hash.

Indicators come from analysts (single entry, pasted lists) or from https feeds that the worker
downloads on each feed's interval, before the detection cycle. Feed URLs must resolve to public
addresses, redirects are refused, and size and time are limited, so the server cannot be made
to fetch internal services. The built-in `indicator_match` rule loads the organization's
active indicators (not expired, not false positive, above a confidence threshold), searches new
events for exact matches in the IP, domain, URL and hash fields, raises one alert per indicator
value and increments the indicator's hit count. Imported and feed indicators stay unverified
until an analyst reviews them.

### MITRE ATT&CK (Phase 07)

An administrator runs `python -m app.cli attack-import`. The CLI downloads `index.json` and
the Enterprise ATT&CK STIX 2.1 bundle from MITRE's `attack-stix-data` repository over https
(only that host and path are accepted), or reads a local file / standard input for offline
servers. The parser takes tactics in matrix order from the `x-mitre-matrix` object, techniques
from `attack-pattern` objects, and replacements from `revoked-by` relationships. The import is
one transaction, recorded with its version and SHA-256; importing the same file again changes
nothing. Framework tables are global reference data; mappings are per organization.

Rules map to technique IDs (`rule_techniques`: built-in mappings come with the rule
definitions, analysts change them through the API, every change is audited). When the worker
creates an alert it copies the rule's technique IDs into `alerts.attack_techniques`, so later
mapping changes do not rewrite history. Coverage is computed on request: a technique is
covered when an enabled rule maps to it, partial when only its sub-techniques are covered.
Alert counts per technique use PostgreSQL `jsonb_array_elements_text` over the last 30 days.
The same data is exported as an ATT&CK Navigator layer. Techniques found in an investigation
are recorded on the incident by analysts with a confidence level; mappings alone never mark
an incident.

### Response workflows and reports (Phase 08)

A playbook is a list of steps. Starting it creates an execution with a snapshot of the steps;
the response service runs them in order inside the API request (manual runs) or the worker
(automatic runs on new alerts). A step that needs approval stops the run as
`awaiting_approval` and notifies approvers; another person with `response:approve` decides,
and the run continues in that request. A manual task stops the run as `waiting_manual` until a
person records that the work was done. Actions only change Sentinel data (comment, assign,
incident, notification) or send an approved webhook (https, public address, no redirects).
Nothing is executed on endpoints or network devices. Every start, decision, step result,
cancel and rollback is written to the audit log.

Reports are built from PostgreSQL and Elasticsearch at request time (or by the worker for
schedules), rendered to CSV or PDF (fpdf2, pure Python), hashed with SHA-256 and stored in the
`reports` table. Each report type requires the read permissions for the data it contains, in
addition to `reports:read`.

## 4. Authentication and authorization flow

```mermaid
sequenceDiagram
    participant U as User (browser)
    participant API as FastAPI
    participant DB as PostgreSQL
    U->>API: POST /api/v1/auth/login {email, password, totp_code?}
    API->>DB: load user (by org + email), check lockout
    API->>API: verify Argon2id hash, verify TOTP if MFA enabled
    API->>DB: insert user_sessions (refresh token SHA-256), login_history, audit_logs
    API-->>U: access_token (JWT, 15 min) + refresh_token (opaque, 7 days)
    U->>API: GET /api/v1/users (Authorization: Bearer)
    API->>API: decode JWT, check session not revoked, load permissions
    API->>DB: query scoped by organization_id
    API-->>U: 200 page of users
    U->>API: POST /api/v1/auth/refresh {refresh_token}
    API->>DB: rotate session token hash
    API-->>U: new token pair
```

- The access token's `sid` claim links to `user_sessions.id`; revoking a session or deactivating
  a user invalidates access tokens immediately (checked on every request).
- Permissions are strings like `users:read`, `alerts:write`. Endpoints declare them with
  `Depends(require_permission("users:write"))`.

## 5. Multi-tenancy

- `organizations` is the tenant root. Every business table has a non-null `organization_id`
  foreign key and an index that starts with it.
- The authenticated principal carries `organization_id`; services always filter on it.
- Elasticsearch indices are per organization (`sentinel-events-<org_slug>-*`) so isolation holds
  even for raw search.
- Future: PostgreSQL row-level security as a second defensive layer.

## 6. Deployment topology (MVP)

```mermaid
flowchart LR
    Browser -->|HTTPS| Proxy[Reverse proxy<br/>TLS]
    Proxy --> FE[frontend<br/>static build]
    Proxy --> BE[backend<br/>uvicorn]
    BE --> PG[(postgres)]
    BE --> ES[(elasticsearch)]
    BE --> RD[(redis)]
    W[worker] --> RD
    W --> ES
    W --> PG
```

Compose today (Phase 03): `postgres`, `elasticsearch`, `redis`, `backend`, `worker` and
`frontend`. Other services (sensors, proxy) are added in the phase that first needs them, to
avoid unused infrastructure.

## 7. Module dependency order

```mermaid
flowchart LR
    M09[09 Users & Access] --> M02[02 Log Mgmt]
    M02 --> M03[03 Detection]
    M03 --> M04[04 Alerts]
    M04 --> M01[01 Dashboard]
    M02 --> M06[06 Endpoints]
    M02 --> M05[05 Network]
    M04 --> M07[07 Incidents]
    M08[08 Threat Intel] --> M03
    M02 --> M08
    M03 --> M10[10 MITRE]
    M07 --> M11[11 Response]
    M07 & M10 & M04 --> M12[12 Reports]
```

Module 09 (users, roles, permissions, audit) is the foundation every other module depends on.

## 8. Observability

- Structured JSON logs (request ID, user ID, organization ID; secrets redacted).
- `/health` (liveness) and `/ready` (database connectivity; later ES and Redis).
- Ingestion counters (received, accepted, duplicate, failed) persisted per batch for the
  dashboard's data collection status.
