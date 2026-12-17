"""Ingestion pipeline: validate → normalize → deduplicate → store → record metadata."""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from elasticsearch import ApiError, TransportError, helpers
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.search import ensure_index_template, get_es, index_for
from app.models import IngestionFailure, LogSource, Organization, SecurityEventBatch
from app.schemas.events import RawEvent
from app.services.ingest.common import (
    Normalized,
    canonical_json,
    redact,
    redact_value,
    sha256_hex,
)
from app.services.ingest.normalizers import NORMALIZERS, NormalizationError

logger = logging.getLogger("sentinel.ingest")
EXCERPT_LIMIT = 2000
STORE_ATTEMPTS = 3


@dataclass
class Failure:
    position: int
    reason: str
    detail: str
    raw: str


@dataclass
class IngestResult:
    batch_id: uuid.UUID
    status: str
    received: int
    accepted: int = 0
    duplicates: int = 0
    failures: list[Failure] = field(default_factory=list)


def _raw_text(raw: dict[str, Any]) -> str:
    return canonical_json(raw)


def build_document(
    n: Normalized,
    *,
    org: Organization,
    source: LogSource,
    batch_id: uuid.UUID,
    raw_text: str,
    labels: dict[str, str] | None,
    ingested: datetime,
    agent: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a normalized event into the stored document (ECS-aligned)."""
    raw_hash = sha256_hex(raw_text)
    # Deterministic id: identical raw events from the same source are stored once.
    event_id = sha256_hex(f"{org.id}|{source.id}|{raw_hash}")
    origin = "synthetic" if (labels or {}).get("synthetic", "").lower() == "true" else "real"
    doc: dict[str, Any] = {
        "@timestamp": n.timestamp.isoformat(),
        "message": redact(n.message)[: get_settings().ingest_max_message_bytes],
        "event": {
            "id": event_id,
            "kind": n.kind or "event",
            "category": n.category,
            "type": n.type,
            "action": n.action,
            "outcome": n.outcome,
            "code": n.code,
            "severity": n.severity,
            "dataset": n.dataset or source.source_type,
            "ingested": ingested.isoformat(),
            "original_timestamp": n.original_timestamp,
            "dataset_origin": origin,
        },
        "organization": {"id": str(org.id)},
        "observer": {
            "source_id": str(source.id),
            "source_name": source.name,
            "batch_id": str(batch_id),
        },
        "host": {"name": n.host_name, "ip": n.host_ip, "os": {"family": n.os_family}},
        "source": {"ip": n.source_ip, "port": n.source_port},
        "destination": {"ip": n.destination_ip, "port": n.destination_port},
        "network": {"transport": n.transport},
        "user": {"name": n.user_name, "target": {"name": n.target_user}},
        "process": {
            "name": n.process_name,
            "pid": n.process_pid,
            "executable": n.process_executable,
            "command_line": redact(n.command_line) if n.command_line else None,
        },
        "log": {
            "level": n.log_level,
            "original": redact(raw_text)[: EXCERPT_LIMIT * 4],
            "original_sha256": raw_hash,
        },
        "labels": {k[:64]: v[:256] for k, v in (labels or {}).items()},
        "tags": sorted(set(n.tags)),
    }
    if n.extra:
        doc["sentinel"] = redact_value(n.extra)
    if n.ecs:
        _merge(doc, redact_value(n.ecs))
    if agent:
        doc["agent"] = agent
    return _prune(doc)


def _merge(target: dict[str, Any], extra: dict[str, Any]) -> None:
    """Deep-merge ECS fields; values already set by the normalizer's core fields win."""
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge(target[key], value)
        elif target.get(key) is None:
            target[key] = value


def _prune(value: Any) -> Any:
    """Remove None values and empty objects so documents stay compact."""
    if isinstance(value, dict):
        cleaned = {k: _prune(v) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, {}, [])}
    return value


def _store(docs: list[tuple[str, dict[str, Any]]]) -> tuple[int, int, dict[str, str]]:
    """Bulk-create documents. Returns (created, duplicates, {event_id: error}).

    Raises AppError(503) if Elasticsearch stays unreachable, so the collector retries the
    whole batch; deterministic ids make that retry safe.
    """
    if not docs:
        return 0, 0, {}
    actions = [
        {"_op_type": "create", "_index": index, "_id": doc["event"]["id"], "_source": doc}
        for index, doc in docs
    ]
    last_error: Exception | None = None
    for attempt in range(1, STORE_ATTEMPTS + 1):
        try:
            ensure_index_template()
            created, duplicates, errors = 0, 0, {}
            for ok, item in helpers.streaming_bulk(
                get_es(),
                actions,
                raise_on_error=False,
                raise_on_exception=False,
                # One bulk request per ingest request, so the batch waits for a single
                # refresh (events are searchable when the response is sent).
                refresh="wait_for",
                chunk_size=max(1, len(actions)),
            ):
                info = item.get("create", {})
                if ok:
                    created += 1
                elif info.get("status") == 409:
                    duplicates += 1
                else:
                    err = info.get("error") or {}
                    reason = err.get("reason") if isinstance(err, dict) else str(err)
                    errors[info.get("_id", "")] = str(reason)[:300]
            return created, duplicates, errors
        except (TransportError, ApiError, ConnectionError) as exc:
            last_error = exc
            logger.warning("Elasticsearch store attempt %s failed: %s", attempt, exc)
            time.sleep(0.2 * 2**attempt)
    raise AppError(
        503, "storage_unavailable", "Event storage is temporarily unavailable; retry the batch"
    ) from last_error


def ingest(
    db: Session,
    source: LogSource,
    raw_events: list[dict[str, Any]],
    agent: dict[str, Any] | None = None,
) -> IngestResult:
    started = time.monotonic()
    settings = get_settings()
    now = datetime.now(UTC)
    org = db.get(Organization, source.organization_id)
    if org is None or not org.is_active:
        raise AppError(403, "forbidden", "Organization is not active")
    if len(raw_events) > settings.ingest_max_events:
        raise AppError(
            413, "batch_too_large", f"At most {settings.ingest_max_events} events per request"
        )

    batch_id = uuid.uuid4()
    result = IngestResult(batch_id=batch_id, status="stored", received=len(raw_events))
    normalizer = NORMALIZERS[source.source_type]
    pending: list[tuple[str, dict[str, Any]]] = []
    positions: dict[str, int] = {}
    raw_hashes: list[str] = []
    event_times: list[datetime] = []

    for position, item in enumerate(raw_events):
        raw_text = _raw_text(item)
        raw_hashes.append(sha256_hex(raw_text))
        if len(raw_text.encode()) > settings.ingest_max_message_bytes:
            result.failures.append(
                Failure(position, "too_large", "event exceeds size limit", raw_text)
            )
            continue
        try:
            if "message" not in item and isinstance(item.get("log"), str):
                item = {**item, "message": item["log"]}  # Fluent Bit tail input uses "log"
            raw = RawEvent.model_validate(item)
            normalized = normalizer(raw, now)
        except ValidationError as exc:
            result.failures.append(
                Failure(position, "invalid_schema", exc.errors()[0].get("msg", "invalid"), raw_text)
            )
            continue
        except NormalizationError as exc:
            result.failures.append(Failure(position, exc.reason, exc.detail, raw_text))
            continue
        doc = build_document(
            normalized,
            org=org,
            source=source,
            batch_id=batch_id,
            raw_text=raw_text,
            labels=raw.labels,
            ingested=now,
            agent=agent,
        )
        event_id = doc["event"]["id"]
        if event_id in positions:  # duplicate inside the same batch
            result.duplicates += 1
            continue
        positions[event_id] = position
        pending.append((index_for(org.slug, normalized.timestamp), doc))
        event_times.append(normalized.timestamp)

    created, duplicates, errors = _store(pending)
    result.accepted = created
    result.duplicates += duplicates
    for event_id, reason in errors.items():
        pos = positions.get(event_id, -1)
        result.failures.append(
            Failure(pos, "storage_rejected", reason, _raw_text(raw_events[pos]) if pos >= 0 else "")
        )

    if result.failures and (result.accepted or result.duplicates):
        result.status = "partial"
    elif result.failures:
        result.status = "rejected"

    _record(db, source, result, raw_hashes, event_times, now, started)
    return result


def _record(
    db: Session,
    source: LogSource,
    result: IngestResult,
    raw_hashes: list[str],
    event_times: list[datetime],
    now: datetime,
    started: float,
) -> None:
    # Lock the source row so concurrent batches extend the integrity chain one at a time.
    locked = db.scalar(select(LogSource).where(LogSource.id == source.id).with_for_update())
    if locked is None:  # source deleted mid-request
        raise AppError(404, "not_found", "Log source not found")
    content_hash = sha256_hex("\n".join(raw_hashes))
    previous = locked.last_chain_hash
    chain = sha256_hex(f"{previous or ''}:{content_hash}")
    batch = SecurityEventBatch(
        id=result.batch_id,
        organization_id=locked.organization_id,
        source_id=locked.id,
        received_at=now,
        status=result.status,
        received=result.received,
        accepted=result.accepted,
        duplicates=result.duplicates,
        failed=len(result.failures),
        first_event_at=min(event_times) if event_times else None,
        last_event_at=max(event_times) if event_times else None,
        processing_ms=int((time.monotonic() - started) * 1000),
        content_sha256=content_hash,
        previous_chain_hash=previous,
        chain_hash=chain,
    )
    db.add(batch)
    db.flush()
    for f in result.failures:
        db.add(IngestionFailure(
            organization_id=locked.organization_id, source_id=locked.id, batch_id=batch.id,
            position=f.position, reason=f.reason, detail=f.detail[:500],
            raw_excerpt=redact(f.raw)[:EXCERPT_LIMIT], received_at=now,
        ))  # fmt: skip
    db.execute(
        update(LogSource)
        .where(LogSource.id == locked.id)
        .values(
            last_seen_at=now,
            last_chain_hash=chain,
            events_accepted_total=LogSource.events_accepted_total + result.accepted,
        )
    )
    db.commit()
