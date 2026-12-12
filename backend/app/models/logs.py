"""Module 02 — log sources, ingestion batches (event metadata) and ingestion failures.

Event documents themselves live in Elasticsearch; PostgreSQL keeps the business records
needed for collection status, integrity verification and failure review.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin

SOURCE_TYPES = (
    "linux_auth",
    "linux_syslog",
    "windows_security",
    "json_app",
    "firewall",
    "postgresql",
    "zeek",
    "suricata",
    "agent",
)


class LogSource(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "log_sources"
    __table_args__ = (
        UniqueConstraint("organization_id", "name"),
        CheckConstraint(
            "source_type IN (" + ", ".join(f"'{t}'" for t in SOURCE_TYPES) + ")",
            name="source_type_valid",
        ),
        CheckConstraint("retention_days BETWEEN 1 AND 3650", name="retention_days_range"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    api_key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    events_accepted_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_chain_hash: Mapped[str | None] = mapped_column(String(64))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class SecurityEventBatch(UUIDPrimaryKeyMixin, TenantMixin, Base):
    """One ingestion request. Stored in `security_events_metadata`."""

    __tablename__ = "security_events_metadata"
    __table_args__ = (
        Index("ix_security_events_metadata_org_received", "organization_id", "received_at"),
        Index("ix_security_events_metadata_source_received", "source_id", "received_at"),
        CheckConstraint("status IN ('stored', 'partial', 'rejected')", name="status_valid"),
    )

    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    received: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    accepted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    processing_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Integrity: SHA-256 over the ordered raw event hashes, chained to the previous batch.
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_chain_hash: Mapped[str | None] = mapped_column(String(64))
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class IngestionFailure(UUIDPrimaryKeyMixin, TenantMixin, Base):
    __tablename__ = "ingestion_failures"
    __table_args__ = (
        Index("ix_ingestion_failures_org_received", "organization_id", "received_at"),
    )

    source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("log_sources.id", ondelete="CASCADE")
    )
    batch_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("security_events_metadata.id", ondelete="CASCADE")
    )
    position: Mapped[int | None] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    raw_excerpt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
