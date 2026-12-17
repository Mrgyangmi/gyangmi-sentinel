"""Module 11 — automated response: playbooks, executions and per-step logs.

Sentinel never performs destructive or disruptive actions itself. Steps that could disrupt
systems or send data outside Sentinel wait for explicit approval by a second person with
`response:approve`; disruptive work on hosts and networks is recorded as a manual task that a
person performs with their own tools and then marks as done.
"""

import uuid
from datetime import datetime
from typing import Any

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
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin

PLAYBOOK_TRIGGERS = ("manual", "alert")
EXECUTION_STATUSES = (
    "running",
    "awaiting_approval",
    "waiting_manual",
    "completed",
    "failed",
    "rejected",
    "cancelled",
    "rolled_back",
)
STEP_STATUSES = (
    "pending",
    "awaiting_approval",
    "manual_pending",
    "succeeded",
    "failed",
    "skipped",
    "rejected",
    "rolled_back",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class ResponsePlaybook(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "response_playbooks"
    __table_args__ = (
        UniqueConstraint("organization_id", "name"),
        CheckConstraint(_in("trigger", PLAYBOOK_TRIGGERS), name="trigger_valid"),
    )

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    trigger_min_severity: Mapped[str | None] = mapped_column(String(16))
    trigger_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="SET NULL")
    )
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class ResponseExecution(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    __tablename__ = "response_executions"
    __table_args__ = (
        CheckConstraint(_in("status", EXECUTION_STATUSES), name="status_valid"),
        CheckConstraint(_in("target_type", ("alert", "incident")), name="target_type_valid"),
        # An alert-triggered playbook runs at most once per alert.
        Index(
            "uq_response_executions_automatic",
            "playbook_id",
            "target_id",
            unique=True,
            postgresql_where=text("mode = 'automatic'"),
        ),
    )

    playbook_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("response_playbooks.id", ondelete="SET NULL"), index=True
    )
    playbook_name: Mapped[str] = mapped_column(String(200), nullable=False)
    playbook_version: Mapped[int] = mapped_column(Integer, nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    target_label: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ResponseStepRun(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "response_step_runs"
    __table_args__ = (
        UniqueConstraint("execution_id", "position"),
        CheckConstraint(_in("status", STEP_STATUSES), name="status_valid"),
    )

    execution_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("response_executions.id", ondelete="CASCADE"), nullable=False
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    continue_on_error: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    completed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    output: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    rollback: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
