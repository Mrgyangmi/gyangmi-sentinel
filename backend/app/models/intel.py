"""Module 08 — threat intelligence: indicators with source, confidence and expiry, and feeds.

An indicator from a feed is *unverified* until an analyst reviews it. A match against an event
is a lead to investigate, not proof of malicious activity.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin

INDICATOR_TYPES = ("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5")
INDICATOR_STATUSES = ("unverified", "confirmed", "false_positive")
INDICATOR_CATEGORIES = (
    "malware", "c2", "phishing", "scanner", "botnet", "spam", "exploit", "suspicious", "other",
)  # fmt: skip
FEED_FORMATS = ("text", "csv")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class ThreatFeed(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "threat_feeds"
    __table_args__ = (
        UniqueConstraint("organization_id", "name"),
        CheckConstraint(_in("format", FEED_FORMATS), name="format_valid"),
        CheckConstraint("default_confidence BETWEEN 0 AND 100", name="confidence_range"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="text")
    default_type: Mapped[str | None] = mapped_column(String(16))
    default_confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    default_category: Mapped[str] = mapped_column(String(32), nullable=False, default="other")
    interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    ttl_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_fetch_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class ThreatIndicator(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        # One row per value and source; the same value from two sources is two rows.
        UniqueConstraint("organization_id", "type", "value", "source_key"),
        CheckConstraint(_in("type", INDICATOR_TYPES), name="type_valid"),
        CheckConstraint(_in("status", INDICATOR_STATUSES), name="status_valid"),
        CheckConstraint(_in("category", INDICATOR_CATEGORIES), name="category_valid"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        Index("ix_threat_indicators_org_value", "organization_id", "value"),
    )

    type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(1000), nullable=False)
    # "manual" or "feed:<feed id>" — part of the uniqueness key (NULLs would not be unique).
    source_key: Mapped[str] = mapped_column(String(64), nullable=False)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("threat_feeds.id", ondelete="CASCADE"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="other")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="unverified")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
