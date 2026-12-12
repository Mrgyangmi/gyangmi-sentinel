import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.logs import SOURCE_TYPES
from app.schemas.common import ORMModel, StrictModel

SourceType = Literal[SOURCE_TYPES]  # type: ignore[valid-type]


class RawHost(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=64)


class RawEvent(BaseModel):
    """One event as sent by a collector. Unknown top-level keys are ignored."""

    model_config = ConfigDict(extra="ignore")
    message: str | None = None
    timestamp: str | None = Field(default=None, max_length=64)
    host: RawHost | None = None
    fields: dict[str, Any] | None = None
    labels: dict[str, str] | None = None


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[dict[str, Any]] = Field(min_length=1)


class IngestFailureOut(BaseModel):
    position: int
    reason: str
    detail: str


class IngestResponse(BaseModel):
    batch_id: uuid.UUID
    status: str
    received: int
    accepted: int
    duplicates: int
    failed: int
    failures: list[IngestFailureOut]


class LogSourceCreate(StrictModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 ._-]+$")
    source_type: SourceType
    description: str = Field(default="", max_length=255)
    retention_days: int = Field(default=90, ge=1, le=3650)


class LogSourceUpdate(StrictModel):
    description: str | None = Field(default=None, max_length=255)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    is_active: bool | None = None


class LogSourceOut(ORMModel):
    id: uuid.UUID
    name: str
    source_type: str
    description: str
    api_key_prefix: str
    is_active: bool
    retention_days: int
    last_seen_at: datetime | None
    events_accepted_total: int
    created_at: datetime


class LogSourceWithKey(LogSourceOut):
    api_key: str = Field(description="Shown once. Store it in the collector configuration.")


class BatchOut(ORMModel):
    id: uuid.UUID
    source_id: uuid.UUID
    received_at: datetime
    status: str
    received: int
    accepted: int
    duplicates: int
    failed: int
    first_event_at: datetime | None
    last_event_at: datetime | None
    processing_ms: int
    chain_hash: str


class FailureOut(ORMModel):
    id: uuid.UUID
    source_id: uuid.UUID | None
    batch_id: uuid.UUID | None
    position: int | None
    reason: str
    detail: str
    raw_excerpt: str
    received_at: datetime


class IntegrityReport(BaseModel):
    source_id: uuid.UUID
    batches_checked: int
    valid: bool
    first_broken_batch_id: uuid.UUID | None = None
    message: str


class EventPage(BaseModel):
    items: list[dict[str, Any]]
    total: int
    total_is_exact: bool
    next_cursor: str | None


class HistogramBucket(BaseModel):
    timestamp: datetime
    count: int


class EventStats(BaseModel):
    total: int
    histogram: list[HistogramBucket]
    interval: str
    by_category: dict[str, int]
    by_outcome: dict[str, int]
    by_dataset: dict[str, int]
    top_source_ips: dict[str, int]
    top_users: dict[str, int]


class RetentionResult(BaseModel):
    source_id: uuid.UUID
    deleted: int
    cutoff: datetime


__all__ = ["StrictModel"]
