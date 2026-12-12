"""Module 06 — endpoints (enrolled agents), enrollment tokens and the agent policy.

Agents authenticate with a per-endpoint key that is stored only as a SHA-256 hash. Enrollment
uses short-lived tokens that are also stored hashed. Agents only read and report; nothing here
lets the server run commands on an endpoint.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin

ENDPOINT_STATUSES = ("active", "revoked")


class EnrollmentToken(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "agent_enrollment_tokens"
    __table_args__ = (
        CheckConstraint("max_uses BETWEEN 1 AND 1000", name="max_uses_range"),
        CheckConstraint("uses >= 0", name="uses_non_negative"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    uses: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class Endpoint(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        CheckConstraint(
            "status IN (" + ", ".join(f"'{s}'" for s in ENDPOINT_STATUSES) + ")",
            name="status_valid",
        ),
    )

    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255))
    os_family: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(128))
    kernel_version: Mapped[str | None] = mapped_column(String(128))
    architecture: Mapped[str | None] = mapped_column(String(32))
    agent_version: Mapped[str | None] = mapped_column(String(32))
    ip_addresses: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    last_remote_ip: Mapped[str | None] = mapped_column(String(64))
    boot_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metrics: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    is_online: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    went_offline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    enrollment_token_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agent_enrollment_tokens.id", ondelete="SET NULL")
    )
    log_source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("log_sources.id", ondelete="RESTRICT"), nullable=False, unique=True
    )
    dropped_events: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AgentPolicy(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    """What agents of one organization collect. Sent to agents with every heartbeat answer."""

    __tablename__ = "agent_policies"
    __table_args__ = (
        UniqueConstraint("organization_id"),
        CheckConstraint("heartbeat_seconds BETWEEN 10 AND 3600", name="heartbeat_range"),
        CheckConstraint("offline_after_seconds BETWEEN 60 AND 86400", name="offline_range"),
        CheckConstraint("fim_interval_seconds BETWEEN 30 AND 86400", name="fim_range"),
        CheckConstraint("process_interval_seconds BETWEEN 0 AND 86400", name="process_range"),
    )

    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    heartbeat_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    offline_after_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    log_files: Mapped[list[dict[str, str]]] = mapped_column(JSONB, nullable=False, default=list)
    fim_paths: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    fim_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    # 0 disables process monitoring.
    process_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
