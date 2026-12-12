"""Module 02 — log source management, collection status, integrity and retention."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import security
from app.core.errors import bad_request, conflict, not_found, unauthorized
from app.core.search import get_es, index_pattern
from app.models import IngestionFailure, LogSource, Organization, SecurityEventBatch
from app.schemas.common import PageParams
from app.schemas.events import IntegrityReport, LogSourceCreate, LogSourceUpdate
from app.services import audit
from app.services.ingest.common import sha256_hex
from app.services.principal import Principal

KEY_PREFIX = "gsk_"


def _new_key() -> tuple[str, str, str]:
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    return key, key[:12], security.hash_token(key)


AGENT_SOURCE_MESSAGE = (
    "Agent sources are created when an endpoint enrolls and use the agent's own key"
)


def authenticate_source(db: Session, api_key: str | None) -> LogSource:
    if not api_key or not api_key.startswith(KEY_PREFIX) or len(api_key) > 100:
        raise unauthorized("Valid source key required")
    source = db.scalar(
        select(LogSource).where(LogSource.api_key_hash == security.hash_token(api_key))
    )
    # Agent sources accept events only through the agent API (which pins the host identity).
    if source is None or not source.is_active or source.source_type == "agent":
        raise unauthorized("Valid source key required")
    return source


def get_source(db: Session, principal: Principal, source_id: uuid.UUID) -> LogSource:
    source = db.scalar(
        select(LogSource).where(
            LogSource.id == source_id, LogSource.organization_id == principal.organization_id
        )
    )
    if source is None:
        raise not_found("Log source")
    return source


def list_sources(db: Session, principal: Principal) -> list[LogSource]:
    return list(
        db.scalars(
            select(LogSource)
            .where(LogSource.organization_id == principal.organization_id)
            .order_by(LogSource.name)
        ).all()
    )


def create_source(
    db: Session, principal: Principal, data: LogSourceCreate
) -> tuple[LogSource, str]:
    exists = db.scalar(
        select(LogSource.id).where(
            LogSource.organization_id == principal.organization_id, LogSource.name == data.name
        )
    )
    if exists:
        raise conflict("A log source with this name already exists")
    if data.source_type == "agent":
        raise bad_request(AGENT_SOURCE_MESSAGE, "agent_source_managed")
    key, prefix, key_hash = _new_key()
    source = LogSource(
        organization_id=principal.organization_id,
        name=data.name,
        source_type=data.source_type,
        description=data.description,
        retention_days=data.retention_days,
        api_key_prefix=prefix,
        api_key_hash=key_hash,
        created_by=principal.user_id,
    )
    db.add(source)
    db.flush()
    audit.record(
        db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
        action="log_source.create", target_type="log_source", target_id=source.id,
        details={"name": data.name, "source_type": data.source_type},
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()
    return source, key


def update_source(
    db: Session, principal: Principal, source_id: uuid.UUID, data: LogSourceUpdate
) -> LogSource:
    source = get_source(db, principal, source_id)
    changes = data.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(source, key, value)
    if changes:
        audit.record(
            db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
            action="log_source.update", target_type="log_source", target_id=source.id,
            details=changes, ip_address=principal.ip_address,
        )  # fmt: skip
    db.commit()
    return source


def rotate_key(db: Session, principal: Principal, source_id: uuid.UUID) -> tuple[LogSource, str]:
    source = get_source(db, principal, source_id)
    if source.source_type == "agent":
        raise bad_request(AGENT_SOURCE_MESSAGE, "agent_source_managed")
    key, prefix, key_hash = _new_key()
    source.api_key_prefix, source.api_key_hash = prefix, key_hash
    audit.record(
        db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
        action="log_source.rotate_key", target_type="log_source", target_id=source.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()
    return source, key


def list_batches(
    db: Session, principal: Principal, params: PageParams, source_id: uuid.UUID | None
) -> tuple[list[SecurityEventBatch], int]:
    stmt = select(SecurityEventBatch).where(
        SecurityEventBatch.organization_id == principal.organization_id
    )
    if source_id:
        stmt = stmt.where(SecurityEventBatch.source_id == source_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(SecurityEventBatch.received_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).all()
    return list(rows), total


def list_failures(
    db: Session,
    principal: Principal,
    params: PageParams,
    source_id: uuid.UUID | None,
    reason: str | None,
) -> tuple[list[IngestionFailure], int]:
    stmt = select(IngestionFailure).where(
        IngestionFailure.organization_id == principal.organization_id
    )
    if source_id:
        stmt = stmt.where(IngestionFailure.source_id == source_id)
    if reason:
        stmt = stmt.where(IngestionFailure.reason == reason)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(IngestionFailure.received_at.desc(), IngestionFailure.position)
        .offset(params.offset)
        .limit(params.page_size)
    ).all()
    return list(rows), total


def verify_integrity(db: Session, principal: Principal, source_id: uuid.UUID) -> IntegrityReport:
    """Recompute the hash chain of all batches of a source.

    Detects deleted, reordered or modified batch records in PostgreSQL. It does not prove
    the Elasticsearch documents are unchanged; each document's `log.original_sha256`
    supports spot checks (see Known Limitations).
    """
    source = get_source(db, principal, source_id)
    batches = db.scalars(
        select(SecurityEventBatch)
        .where(SecurityEventBatch.source_id == source.id)
        .order_by(SecurityEventBatch.received_at, SecurityEventBatch.id)
    ).all()
    previous: str | None = None
    for batch in batches:
        expected = sha256_hex(f"{previous or ''}:{batch.content_sha256}")
        if batch.previous_chain_hash != previous or batch.chain_hash != expected:
            return IntegrityReport(
                source_id=source.id, batches_checked=len(batches), valid=False,
                first_broken_batch_id=batch.id,
                message="Hash chain broken: a batch record was modified, removed or reordered",
            )  # fmt: skip
        previous = batch.chain_hash
    if previous != source.last_chain_hash:
        return IntegrityReport(
            source_id=source.id, batches_checked=len(batches), valid=False,
            message="Latest chain hash does not match the source record",
        )  # fmt: skip
    return IntegrityReport(
        source_id=source.id, batches_checked=len(batches), valid=True,
        message="Hash chain verified",
    )  # fmt: skip


def apply_retention(
    db: Session, organization: Organization, source: LogSource, now: datetime | None = None
) -> tuple[int, datetime]:
    """Delete this source's events older than its retention period."""
    cutoff = (now or datetime.now(UTC)) - timedelta(days=source.retention_days)
    response = get_es().delete_by_query(
        index=index_pattern(organization.slug),
        query={"bool": {"filter": [
            {"term": {"observer.source_id": str(source.id)}},
            {"range": {"@timestamp": {"lt": cutoff.isoformat()}}},
        ]}},
        conflicts="proceed",
        refresh=True,
        allow_no_indices=True,
    )  # fmt: skip
    deleted = int(response.get("deleted", 0))
    audit.record(
        db, organization_id=organization.id, action="log_source.retention_applied",
        target_type="log_source", target_id=source.id,
        details={"deleted": deleted, "cutoff": cutoff.isoformat()},
    )  # fmt: skip
    db.commit()
    return deleted, cutoff
