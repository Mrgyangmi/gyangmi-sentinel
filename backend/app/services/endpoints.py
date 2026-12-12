"""Endpoint monitoring: enrollment tokens, agent enrollment and authentication, heartbeats,
agent event intake, the per-organization agent policy and offline detection.

Agents only read and report. The server never sends commands to an endpoint; revoking an
endpoint only invalidates its key on the server.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import security
from app.core.errors import AppError, bad_request, not_found, unauthorized
from app.models import AgentPolicy, Endpoint, EnrollmentToken, LogSource, Organization
from app.services import audit
from app.services.ingest.agent import LOG_TYPES
from app.services.ingest.common import valid_ip
from app.services.ingest.pipeline import IngestResult, ingest
from app.services.principal import Principal

log = logging.getLogger("sentinel.endpoints")

TOKEN_PREFIX = "gse_"  # noqa: S105 - a public prefix of enrollment tokens, not a secret
AGENT_KEY_PREFIX = "gsa_"  # per-endpoint agent key
AGENT_EVENT_KINDS = {"log", "fim", "process"}

DEFAULT_LOG_FILES: list[dict[str, str]] = [
    {"path": "/var/log/auth.log", "log_type": "linux_auth"},
    {"path": "/var/log/secure", "log_type": "linux_auth"},
    {"path": "/var/log/syslog", "log_type": "linux_syslog"},
    {"path": "/var/log/messages", "log_type": "linux_syslog"},
]
DEFAULT_FIM_PATHS: list[str] = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/hosts",
]


def _new_secret(prefix: str) -> tuple[str, str, str]:
    value = prefix + secrets.token_urlsafe(32)
    return value, value[: len(prefix) + 6], security.hash_token(value)


# --------------------------------------------------------------------------- enrollment tokens


def create_token(
    db: Session, principal: Principal, name: str, expires_in_hours: int, max_uses: int
) -> tuple[EnrollmentToken, str]:
    value, prefix, digest = _new_secret(TOKEN_PREFIX)
    token = EnrollmentToken(
        organization_id=principal.organization_id,
        name=name.strip(),
        token_prefix=prefix,
        token_hash=digest,
        expires_at=datetime.now(UTC) + timedelta(hours=expires_in_hours),
        max_uses=max_uses,
        uses=0,
        created_by=principal.user_id,
    )
    db.add(token)
    db.flush()
    audit.record(db, organization_id=principal.organization_id, action="agent_token.create",
                 target_type="agent_enrollment_token", target_id=token.id,
                 actor_user_id=principal.user_id, ip_address=principal.ip_address,
                 details={"name": token.name, "max_uses": max_uses,
                          "expires_at": token.expires_at.isoformat()})  # fmt: skip
    db.commit()
    return token, value


def list_tokens(db: Session, principal: Principal) -> list[EnrollmentToken]:
    return list(
        db.scalars(
            select(EnrollmentToken)
            .where(EnrollmentToken.organization_id == principal.organization_id)
            .order_by(EnrollmentToken.created_at.desc())
        ).all()
    )


def revoke_token(db: Session, principal: Principal, token_id: uuid.UUID) -> EnrollmentToken:
    token = db.scalar(
        select(EnrollmentToken).where(
            EnrollmentToken.id == token_id,
            EnrollmentToken.organization_id == principal.organization_id,
        )
    )
    if token is None:
        raise not_found("Enrollment token")
    if token.revoked_at is None:
        token.revoked_at = datetime.now(UTC)
        audit.record(db, organization_id=principal.organization_id, action="agent_token.revoke",
                     target_type="agent_enrollment_token", target_id=token.id,
                     actor_user_id=principal.user_id, ip_address=principal.ip_address)  # fmt: skip
        db.commit()
    return token


def token_state(token: EnrollmentToken, now: datetime | None = None) -> str:
    now = now or datetime.now(UTC)
    if token.revoked_at is not None:
        return "revoked"
    if token.uses >= token.max_uses:
        return "used"
    if token.expires_at <= now:
        return "expired"
    return "active"


# ------------------------------------------------------------------------------------ policy


def get_policy(db: Session, organization_id: uuid.UUID) -> AgentPolicy:
    policy = db.scalar(select(AgentPolicy).where(AgentPolicy.organization_id == organization_id))
    if policy is None:
        policy = AgentPolicy(
            organization_id=organization_id,
            version=1,
            heartbeat_seconds=30,
            offline_after_seconds=300,
            log_files=list(DEFAULT_LOG_FILES),
            fim_paths=list(DEFAULT_FIM_PATHS),
            fim_interval_seconds=300,
            process_interval_seconds=60,
        )
        db.add(policy)
        db.flush()
    return policy


def update_policy(db: Session, principal: Principal, changes: dict[str, Any]) -> AgentPolicy:
    policy = get_policy(db, principal.organization_id)
    for f in changes.get("log_files") or []:
        if f["log_type"] not in LOG_TYPES:
            raise bad_request(f"log_type must be one of {', '.join(LOG_TYPES)}", "invalid_log_type")
    changed = {k: v for k, v in changes.items() if v is not None and getattr(policy, k) != v}
    if changed:
        for key, value in changed.items():
            setattr(policy, key, value)
        policy.version += 1
        policy.updated_by = principal.user_id
        audit.record(db, organization_id=principal.organization_id, action="agent_policy.update",
                     target_type="agent_policy", target_id=policy.id,
                     actor_user_id=principal.user_id, ip_address=principal.ip_address,
                     details={"fields": sorted(changed), "version": policy.version})  # fmt: skip
    db.commit()
    return policy


def policy_for_agent(policy: AgentPolicy) -> dict[str, Any]:
    return {
        "version": policy.version,
        "heartbeat_seconds": policy.heartbeat_seconds,
        "log_files": policy.log_files,
        "fim_paths": policy.fim_paths,
        "fim_interval_seconds": policy.fim_interval_seconds,
        "process_interval_seconds": policy.process_interval_seconds,
    }


# ------------------------------------------------------------------------------- agent side


def _clean_inventory(data: dict[str, Any]) -> dict[str, Any]:
    ips = [ip for ip in (valid_ip(v) for v in (data.get("ip_addresses") or [])[:32]) if ip]
    out: dict[str, Any] = {"ip_addresses": sorted(set(ips))}
    for key, limit in (("os_name", 128), ("os_version", 128), ("kernel_version", 128),
                       ("architecture", 32), ("agent_version", 32)):  # fmt: skip
        if data.get(key):
            out[key] = str(data[key])[:limit]
    if data.get("os_family"):
        out["os_family"] = str(data["os_family"]).lower()[:32]
    if isinstance(data.get("boot_time"), datetime):
        out["boot_time"] = data["boot_time"]
    return out


def _status_event(db: Session, endpoint: Endpoint, action: str, detail: str = "") -> None:
    """Record a platform event (enrolled/offline/online/revoked) in the endpoint's event stream,
    where detection rules can see it."""
    source = db.get(LogSource, endpoint.log_source_id)
    if source is None:
        return
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "host": {"name": endpoint.hostname},
        "fields": {
            "kind": "status",
            "action": action,
            "detail": detail,
            "nonce": uuid.uuid4().hex,
        },  # fmt: skip
    }
    try:
        ingest(db, source, [event], agent=_agent_block(endpoint))
    except AppError:
        # Elasticsearch down: the state change is still stored in PostgreSQL and the audit log.
        log.warning("could not store %s event for endpoint %s", action, endpoint.id)


def _agent_block(endpoint: Endpoint) -> dict[str, Any]:
    return {"id": str(endpoint.id), "name": endpoint.hostname, "type": "gyangmi-agent",
            "version": endpoint.agent_version}  # fmt: skip


def enroll(
    db: Session, token_value: str, inventory: dict[str, Any], hostname: str, remote_ip: str | None
) -> tuple[Endpoint, str, AgentPolicy]:
    if not token_value.startswith(TOKEN_PREFIX) or len(token_value) > 100:
        raise unauthorized("Valid enrollment token required")
    token = db.scalar(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_hash == security.hash_token(token_value))
        .with_for_update()
    )
    if token is None or token_state(token) != "active":
        raise unauthorized("Valid enrollment token required")
    org = db.get(Organization, token.organization_id)
    if org is None or not org.is_active:
        raise unauthorized("Valid enrollment token required")

    hostname = hostname.strip()[:255]
    source = LogSource(
        organization_id=org.id,
        name=_unique_source_name(db, org.id, f"agent: {hostname}"),
        source_type="agent",
        description="Created automatically when the agent enrolled",
        api_key_prefix="(agent)",
        api_key_hash=security.hash_token(secrets.token_urlsafe(32)),  # unusable, agents use gsa_
        is_active=True,
        retention_days=90,
    )
    db.add(source)
    db.flush()
    key, key_prefix, key_hash = _new_secret(AGENT_KEY_PREFIX)
    now = datetime.now(UTC)
    endpoint = Endpoint(
        organization_id=org.id,
        hostname=hostname,
        status="active",
        is_online=True,
        enrolled_at=now,
        last_seen_at=now,
        last_remote_ip=remote_ip,
        key_prefix=key_prefix,
        key_hash=key_hash,
        enrollment_token_id=token.id,
        log_source_id=source.id,
        metrics={},
        tags=[],
        ip_addresses=[],
        os_family="unknown",
        dropped_events=0,
    )
    for k, v in _clean_inventory(inventory).items():
        setattr(endpoint, k, v)
    db.add(endpoint)
    token.uses += 1
    db.flush()
    audit.record(db, organization_id=org.id, action="endpoint.enroll", target_type="endpoint",
                 target_id=endpoint.id, ip_address=remote_ip,
                 details={"hostname": hostname, "token": token.token_prefix})  # fmt: skip
    policy = get_policy(db, org.id)
    db.commit()
    _status_event(db, endpoint, "endpoint-enrolled")
    return endpoint, key, policy


def _unique_source_name(db: Session, org_id: uuid.UUID, base: str) -> str:
    name, n = base[:100], 2
    while db.scalar(
        select(func.count()).where(LogSource.organization_id == org_id, LogSource.name == name)
    ):
        suffix = f" ({n})"
        name, n = base[: 100 - len(suffix)] + suffix, n + 1
    return name


def authenticate_agent(db: Session, key: str | None) -> Endpoint:
    if not key or not key.startswith(AGENT_KEY_PREFIX) or len(key) > 100:
        raise unauthorized("Valid agent key required")
    endpoint = db.scalar(select(Endpoint).where(Endpoint.key_hash == security.hash_token(key)))
    if endpoint is None or endpoint.status != "active":
        raise unauthorized("Valid agent key required")
    org = db.get(Organization, endpoint.organization_id)
    if org is None or not org.is_active:
        raise unauthorized("Valid agent key required")
    return endpoint


def heartbeat(
    db: Session, endpoint: Endpoint, inventory: dict[str, Any], metrics: dict[str, Any],
    dropped_events: int, remote_ip: str | None,
) -> AgentPolicy:  # fmt: skip
    now = datetime.now(UTC)
    for k, v in _clean_inventory(inventory).items():
        setattr(endpoint, k, v)
    endpoint.metrics = metrics
    endpoint.last_seen_at = now
    endpoint.last_remote_ip = remote_ip
    endpoint.dropped_events = max(0, dropped_events)
    came_back = not endpoint.is_online
    if came_back:
        endpoint.is_online = True
        endpoint.went_offline_at = None
    policy = get_policy(db, endpoint.organization_id)
    db.commit()
    if came_back:
        _status_event(db, endpoint, "endpoint-online")
    return policy


def submit_events(db: Session, endpoint: Endpoint, events: list[dict[str, Any]]) -> IngestResult:
    source = db.get(LogSource, endpoint.log_source_id)
    if source is None:
        raise unauthorized("Valid agent key required")
    prepared = []
    for e in events:
        fields = e.get("fields") if isinstance(e.get("fields"), dict) else {}
        if fields.get("kind") not in AGENT_EVENT_KINDS:
            # Keep the position so the failure report lines up; the normalizer rejects it.
            fields = {**fields, "kind": f"rejected:{fields.get('kind')}"}
        # The enrolled identity wins over anything the event claims.
        prepared.append({**e, "fields": fields, "host": {"name": endpoint.hostname}})
    endpoint.last_seen_at = datetime.now(UTC)
    return ingest(db, source, prepared, agent=_agent_block(endpoint))


# ------------------------------------------------------------------------------- admin side


def get_endpoint(db: Session, principal: Principal, endpoint_id: uuid.UUID) -> Endpoint:
    endpoint = db.scalar(
        select(Endpoint).where(
            Endpoint.id == endpoint_id, Endpoint.organization_id == principal.organization_id
        )
    )
    if endpoint is None:
        raise not_found("Endpoint")
    return endpoint


def list_endpoints(
    db: Session, principal: Principal, state: str | None, q: str | None
) -> list[Endpoint]:
    stmt = select(Endpoint).where(Endpoint.organization_id == principal.organization_id)
    if state == "online":
        stmt = stmt.where(Endpoint.status == "active", Endpoint.is_online.is_(True))
    elif state == "offline":
        stmt = stmt.where(Endpoint.status == "active", Endpoint.is_online.is_(False))
    elif state == "revoked":
        stmt = stmt.where(Endpoint.status == "revoked")
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(
            func.lower(Endpoint.hostname).like(like)
            | func.lower(func.coalesce(Endpoint.display_name, "")).like(like)
        )
    return list(db.scalars(stmt.order_by(Endpoint.hostname)).all())


def endpoint_state(endpoint: Endpoint) -> str:
    if endpoint.status == "revoked":
        return "revoked"
    return "online" if endpoint.is_online else "offline"


def update_endpoint(
    db: Session, principal: Principal, endpoint_id: uuid.UUID, changes: dict[str, Any]
) -> Endpoint:
    endpoint = get_endpoint(db, principal, endpoint_id)
    for key in ("display_name", "tags"):
        if key in changes and changes[key] is not None:
            setattr(endpoint, key, changes[key])
    audit.record(db, organization_id=principal.organization_id, action="endpoint.update",
                 target_type="endpoint", target_id=endpoint.id, actor_user_id=principal.user_id,
                 ip_address=principal.ip_address, details={"fields": sorted(changes)})  # fmt: skip
    db.commit()
    return endpoint


def revoke_endpoint(
    db: Session, principal: Principal, endpoint_id: uuid.UUID, reason: str
) -> Endpoint:
    endpoint = get_endpoint(db, principal, endpoint_id)
    if endpoint.status == "revoked":
        return endpoint
    endpoint.status = "revoked"
    endpoint.revoked_at = datetime.now(UTC)
    audit.record(db, organization_id=principal.organization_id, action="endpoint.revoke",
                 target_type="endpoint", target_id=endpoint.id, actor_user_id=principal.user_id,
                 ip_address=principal.ip_address,
                 details={"hostname": endpoint.hostname, "reason": reason})  # fmt: skip
    db.commit()
    _status_event(db, endpoint, "endpoint-revoked", reason)
    return endpoint


def endpoint_counts(db: Session, organization_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(
        select(Endpoint.status, Endpoint.is_online, func.count())
        .where(Endpoint.organization_id == organization_id)
        .group_by(Endpoint.status, Endpoint.is_online)
    ).all()
    counts = {"total": 0, "online": 0, "offline": 0, "revoked": 0}
    for status, online, n in rows:
        counts["total"] += n
        if status == "revoked":
            counts["revoked"] += n
        else:
            counts["online" if online else "offline"] += n
    return counts


# ------------------------------------------------------------------------- offline detection


def mark_offline(db: Session, now: datetime | None = None) -> int:
    """Called by the worker: endpoints silent for longer than the policy allows go offline."""
    now = now or datetime.now(UTC)
    changed = 0
    policies = {p.organization_id: p for p in db.scalars(select(AgentPolicy)).all()}
    candidates = db.scalars(
        select(Endpoint).where(Endpoint.status == "active", Endpoint.is_online.is_(True))
    ).all()
    for endpoint in candidates:
        policy = policies.get(endpoint.organization_id)
        limit = timedelta(seconds=policy.offline_after_seconds if policy else 300)
        if endpoint.last_seen_at is None or now - endpoint.last_seen_at > limit:
            endpoint.is_online = False
            endpoint.went_offline_at = now
            db.commit()
            last = endpoint.last_seen_at.isoformat() if endpoint.last_seen_at else "never"
            _status_event(db, endpoint, "endpoint-offline", f"last seen {last}")
            changed += 1
    return changed
