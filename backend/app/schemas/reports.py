"""Report API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from app.schemas.common import ORMModel, StrictModel

Format = Literal["pdf", "csv"]
Frequency = Literal["daily", "weekly", "monthly"]


class ReportCreate(StrictModel):
    report_type: str = Field(max_length=32)
    format: Format = "pdf"
    period_start: datetime | None = None
    period_end: datetime | None = None


class ReportOut(ORMModel):
    id: uuid.UUID
    report_type: str
    title: str
    format: str
    period_start: datetime
    period_end: datetime
    status: str
    error: str | None
    size: int
    sha256: str
    row_count: int
    requested_by: uuid.UUID | None
    schedule_id: uuid.UUID | None
    created_at: datetime


class ScheduleCreate(StrictModel):
    name: str = Field(min_length=3, max_length=200)
    report_type: str = Field(max_length=32)
    format: Format = "pdf"
    frequency: Frequency
    is_enabled: bool = True


class ScheduleUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    format: Format | None = None
    frequency: Frequency | None = None
    is_enabled: bool | None = None


class ScheduleOut(ORMModel):
    id: uuid.UUID
    name: str
    report_type: str
    format: str
    frequency: str
    is_enabled: bool
    next_run_at: datetime
    last_run_at: datetime | None
    last_error: str | None
    created_at: datetime
