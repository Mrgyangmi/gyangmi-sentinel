"""Module 10 — MITRE ATT&CK: the framework imported from MITRE's official STIX data, and the
organization's mappings of rules and incidents to techniques.

A mapping says what a rule is designed to detect, or what an analyst believes happened in an
incident. It does not by itself prove that an adversary used the technique.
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
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin

INCIDENT_TECHNIQUE_CONFIDENCE = ("suspected", "likely", "confirmed")
MAPPING_SOURCES = ("builtin", "analyst")


class AttackVersion(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One imported release of an ATT&CK domain. Only the current release keeps its tactic and
    technique rows; older rows are kept as import history."""

    __tablename__ = "attack_versions"
    __table_args__ = (UniqueConstraint("domain", "version"),)

    domain: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str] = mapped_column(String(16), nullable=False)
    source: Mapped[str] = mapped_column(String(500), nullable=False)
    stix_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tactic_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    technique_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class AttackTactic(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "attack_tactics"
    __table_args__ = (UniqueConstraint("version_id", "external_id"),)

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("attack_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    external_id: Mapped[str] = mapped_column(String(16), nullable=False)  # TA0006
    shortname: Mapped[str] = mapped_column(String(64), nullable=False)  # credential-access
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    url: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AttackTechnique(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "attack_techniques"
    __table_args__ = (
        UniqueConstraint("version_id", "external_id"),
        Index("ix_attack_techniques_external_id", "external_id"),
    )

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("attack_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    external_id: Mapped[str] = mapped_column(String(16), nullable=False)  # T1110.001
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    url: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    parent_id: Mapped[str | None] = mapped_column(String(16))  # T1110 for T1110.001
    is_subtechnique: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tactics: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)  # shortnames
    platforms: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    revoked_by: Mapped[str | None] = mapped_column(String(16))
    deprecated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RuleTechnique(TenantMixin, Base):
    """What a detection rule is designed to detect, by ATT&CK technique ID. IDs are stored as
    text so mappings survive a framework update."""

    __tablename__ = "rule_techniques"
    __table_args__ = (
        CheckConstraint(
            "source IN (" + ", ".join(repr(s) for s in MAPPING_SOURCES) + ")", name="source_valid"
        ),
    )

    rule_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="CASCADE"), primary_key=True
    )
    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="analyst")
    mapped_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class IncidentTechnique(TenantMixin, Base):
    """An analyst's assessment that a technique was used in an incident, with a confidence."""

    __tablename__ = "incident_techniques"
    __table_args__ = (
        CheckConstraint(
            "confidence IN (" + ", ".join(repr(c) for c in INCIDENT_TECHNIQUE_CONFIDENCE) + ")",
            name="confidence_valid",
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="suspected")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    mapped_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
