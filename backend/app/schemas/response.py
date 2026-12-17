"""Response playbook API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel, StrictModel

Action = Literal["notify", "add_comment", "assign", "create_incident", "webhook", "manual_task"]
Severity = Literal["low", "medium", "high", "critical"]


class StepDef(StrictModel):
    action: Action
    name: str = Field(min_length=1, max_length=200)
    params: dict[str, Any] = Field(default_factory=dict)
    continue_on_error: bool = False
    require_approval: bool = Field(
        default=False,
        description="Ask for approval even when the action does not need it. Steps that send "
        "data outside Sentinel or describe disruptive work always need approval.",
    )
    requires_approval: bool | None = Field(
        default=None, description="Computed by the server (returned on read); ignored on input."
    )


class PlaybookCreate(StrictModel):
    name: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)
    trigger: Literal["manual", "alert"] = "manual"
    trigger_min_severity: Severity | None = None
    trigger_rule_id: uuid.UUID | None = None
    steps: list[StepDef] = Field(min_length=1, max_length=20)
    is_enabled: bool = True


class PlaybookUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    trigger: Literal["manual", "alert"] | None = None
    trigger_min_severity: Severity | None = None
    trigger_rule_id: uuid.UUID | None = None
    steps: list[StepDef] | None = Field(default=None, min_length=1, max_length=20)
    is_enabled: bool | None = None


class PlaybookOut(ORMModel):
    id: uuid.UUID
    name: str
    description: str
    trigger: str
    trigger_min_severity: str | None
    trigger_rule_id: uuid.UUID | None
    steps: list[dict[str, Any]]
    is_enabled: bool
    version: int
    created_at: datetime
    updated_at: datetime


class ExecutionCreate(StrictModel):
    playbook_id: uuid.UUID
    target_type: Literal["alert", "incident"]
    target_id: uuid.UUID
    reason: str = Field(default="", max_length=2000)


class Decision(StrictModel):
    reason: str = Field(min_length=3, max_length=2000)


class ManualDone(StrictModel):
    note: str = Field(min_length=3, max_length=2000)


class StepRunOut(ORMModel):
    id: uuid.UUID
    position: int
    action: str
    name: str
    params: dict[str, Any]
    requires_approval: bool
    continue_on_error: bool
    status: str
    decided_by_name: str | None = None
    decided_at: datetime | None
    decision_reason: str
    completed_by_name: str | None = None
    output: dict[str, Any]
    reversible: bool = False
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None


class ExecutionOut(ORMModel):
    id: uuid.UUID
    playbook_id: uuid.UUID | None
    playbook_name: str
    playbook_version: int
    target_type: str
    target_id: uuid.UUID
    target_label: str
    mode: str
    status: str
    reason: str
    requested_by: uuid.UUID | None
    requested_by_name: str | None = None
    created_at: datetime
    finished_at: datetime | None
    waiting_step: str | None = None


class ExecutionDetail(ExecutionOut):
    steps: list[StepRunOut]
    can_approve: bool = False


class ActionInfo(BaseModel):
    action: str
    label: str
    description: str
    requires_approval: str
    reversible: bool
    params: dict[str, str]
