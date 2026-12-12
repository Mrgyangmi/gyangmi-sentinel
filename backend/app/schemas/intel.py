"""Threat intelligence API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.common import ORMModel, StrictModel

IndicatorType = Literal["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"]
IndicatorStatus = Literal["unverified", "confirmed", "false_positive"]
Category = Literal[
    "malware", "c2", "phishing", "scanner", "botnet", "spam", "exploit", "suspicious", "other"
]  # fmt: skip


def _tags(value: list[str]) -> list[str]:
    out: list[str] = []
    for tag in value:
        tag = tag.strip().lower()
        if not tag:
            continue
        if len(tag) > 40:
            raise ValueError("tags are at most 40 characters")
        if tag not in out:
            out.append(tag)
    return out


class IndicatorCreate(StrictModel):
    type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)
    confidence: int = Field(default=50, ge=0, le=100)
    category: Category = "suspicious"
    status: Literal["unverified", "confirmed"] = Field(
        default="unverified",
        description="Use 'confirmed' only after an analyst has verified the indicator.",
    )
    description: str = Field(default="", max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=20)
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)
    source_name: str | None = Field(default=None, max_length=128)

    _clean_tags = field_validator("tags")(_tags)


class IndicatorImport(StrictModel):
    text: str = Field(min_length=1, max_length=2_000_000)
    format: Literal["text", "csv"] = "text"
    type: IndicatorType | None = Field(
        default=None, description="Force a type; by default each value is recognized."
    )
    confidence: int = Field(default=50, ge=0, le=100)
    category: Category = "suspicious"
    source_name: str = Field(min_length=1, max_length=128)
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class IndicatorUpdate(StrictModel):
    confidence: int | None = Field(default=None, ge=0, le=100)
    category: Category | None = None
    description: str | None = Field(default=None, max_length=2000)
    tags: list[str] | None = Field(default=None, max_length=20)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)

    @field_validator("tags")
    @classmethod
    def _clean(cls, value: list[str] | None) -> list[str] | None:
        return _tags(value) if value is not None else None


class IndicatorReview(StrictModel):
    status: IndicatorStatus
    note: str = Field(default="", max_length=2000)


class IndicatorOut(ORMModel):
    id: uuid.UUID
    type: str
    value: str
    source_key: str
    feed_id: uuid.UUID | None
    source_name: str
    confidence: int
    category: str
    status: str
    description: str
    tags: list[str]
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime | None
    hit_count: int
    last_hit_at: datetime | None
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None
    review_note: str | None
    created_at: datetime


class ImportResult(BaseModel):
    added: int
    refreshed: int
    skipped: int
    errors: list[str]


class LookupResult(BaseModel):
    value: str
    recognized_type: str | None
    normalized: str | None
    indicators: list[IndicatorOut]


class IntelStats(BaseModel):
    total: int
    active: int
    expired: int
    with_hits: int
    by_type: dict[str, int]
    by_status: dict[str, int]
    feeds: int
    feeds_failing: int


class FeedCreate(StrictModel):
    name: str = Field(min_length=2, max_length=128)
    url: str = Field(min_length=8, max_length=2048)
    format: Literal["text", "csv"] = "text"
    default_type: IndicatorType | None = None
    default_confidence: int = Field(default=40, ge=0, le=100)
    default_category: Category = "suspicious"
    interval_hours: int = Field(default=24, ge=1, le=24 * 30)
    ttl_days: int = Field(default=30, ge=1, le=365)
    is_enabled: bool = True


class FeedUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    url: str | None = Field(default=None, min_length=8, max_length=2048)
    format: Literal["text", "csv"] | None = None
    default_type: IndicatorType | None = None
    default_confidence: int | None = Field(default=None, ge=0, le=100)
    default_category: Category | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=24 * 30)
    ttl_days: int | None = Field(default=None, ge=1, le=365)
    is_enabled: bool | None = None


class FeedOut(ORMModel):
    id: uuid.UUID
    name: str
    url: str
    format: str
    default_type: str | None
    default_confidence: int
    default_category: str
    interval_hours: int
    ttl_days: int
    is_enabled: bool
    last_fetch_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None
    last_count: int | None
    indicator_count: int = 0
    created_at: datetime


class RefreshResult(BaseModel):
    ok: bool
    added: int = 0
    refreshed: int = 0
    skipped: int = 0
    error: str | None = None
