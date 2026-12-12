"""Incident management API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel, StrictModel

Severity = Literal["low", "medium", "high", "critical"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
Classification = Literal[
    "unauthorized_access", "brute_force", "malware", "phishing", "data_exfiltration",
    "reconnaissance", "denial_of_service", "policy_violation", "insider_threat", "other",
]  # fmt: skip


class IncidentCreate(StrictModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=20000)
    classification: Classification = "other"
    severity: Severity | None = Field(
        default=None, description="Defaults to the highest severity of the linked alerts."
    )
    assignee_id: uuid.UUID | None = None
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)


class IncidentUpdate(StrictModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=20000)
    classification: Classification | None = None
    severity: Severity | None = None
    assignee_id: uuid.UUID | None = None


class StatusChange(StrictModel):
    status: IncidentStatus
    summary: str = Field(default="", max_length=10000)


class AlertLink(StrictModel):
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)


class AlertUnlink(StrictModel):
    reason: str = Field(min_length=3, max_length=1000)


class NoteCreate(StrictModel):
    body: str = Field(min_length=1, max_length=10000)


class FileEvidenceCreate(StrictModel):
    name: str = Field(min_length=1, max_length=255, pattern=r"^[^/\\\x00-\x1f]+$")
    description: str = Field(default="", max_length=2000)
    content_type: str | None = Field(default=None, max_length=127, pattern=r"^[\w.+-]+/[\w.+-]+$")
    content_base64: str = Field(min_length=1, max_length=70_000_000)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")


class EventEvidenceCreate(StrictModel):
    event_id: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)


class AlertEvidenceCreate(StrictModel):
    alert_id: uuid.UUID
    description: str = Field(default="", max_length=2000)


class IncidentOut(ORMModel):
    id: uuid.UUID
    ref: str
    number: int
    title: str
    description: str
    classification: str
    severity: str
    status: str
    assignee_id: uuid.UUID | None
    assignee_name: str | None = None
    created_by: uuid.UUID | None
    opened_at: datetime
    contained_at: datetime | None
    resolved_at: datetime | None
    closed_at: datetime | None
    resolution_summary: str | None
    alert_count: int = 0
    updated_at: datetime


class LinkedAlertOut(BaseModel):
    id: uuid.UUID
    title: str
    severity: str
    status: str
    event_count: int
    first_seen: datetime
    last_seen: datetime
    synthetic: bool


class NoteOut(ORMModel):
    id: uuid.UUID
    author_id: uuid.UUID | None
    author_name: str | None = None
    body: str
    created_at: datetime


class CustodyOut(ORMModel):
    action: str
    actor_user_id: uuid.UUID | None
    actor_name: str | None = None
    sha256: str
    hash_matches: bool
    ip_address: str | None
    created_at: datetime


class EvidenceOut(ORMModel):
    id: uuid.UUID
    kind: str
    name: str
    description: str
    content_type: str
    size: int
    sha256: str
    source_ref: str | None
    collected_by: uuid.UUID | None
    collected_by_name: str | None = None
    collected_at: datetime
    custody: list[CustodyOut] = Field(default_factory=list)


class VerifyOut(BaseModel):
    evidence_id: uuid.UUID
    stored_sha256: str
    computed_sha256: str
    hash_matches: bool


class TimelineItem(BaseModel):
    at: datetime
    kind: str
    summary: str
    actor: str | None
    source: Literal["analyst", "system", "event"]


class IncidentTechniqueOut(BaseModel):
    technique_id: str
    name: str | None
    url: str | None
    confidence: str
    note: str
    mapped_by_name: str | None
    created_at: datetime


class IncidentDetail(IncidentOut):
    alerts: list[LinkedAlertOut]
    techniques: list[IncidentTechniqueOut]
    notes: list[NoteOut]
    evidence: list[EvidenceOut]
    allowed_transitions: list[str]


class IncidentRef(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    status: str


class LinkResult(BaseModel):
    added: int


def as_dict(obj: Any, model: type[BaseModel], **extra: Any) -> dict[str, Any]:
    data = {k: getattr(obj, k) for k in model.model_fields if hasattr(obj, k)}
    data.update(extra)
    return data
