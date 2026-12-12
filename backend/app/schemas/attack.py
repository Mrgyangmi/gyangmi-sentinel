"""MITRE ATT&CK API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel, StrictModel

TECHNIQUE_ID = r"^[Tt]\d{4}(\.\d{3})?$"


TechniqueId = Annotated[str, Field(pattern=TECHNIQUE_ID)]


class TechniqueIds(StrictModel):
    technique_ids: list[TechniqueId] = Field(max_length=50)


class IncidentTechniqueCreate(StrictModel):
    technique_id: str = Field(pattern=TECHNIQUE_ID)
    confidence: Literal["suspected", "likely", "confirmed"] = "suspected"
    note: str = Field(default="", max_length=2000)


class VersionOut(ORMModel):
    domain: str
    version: str
    source: str
    stix_sha256: str
    released_at: datetime | None
    tactic_count: int
    technique_count: int
    is_current: bool
    created_at: datetime


class AttackStatus(BaseModel):
    loaded: bool
    current: VersionOut | None
    history: list[VersionOut]
    platforms: list[str]
    import_command: str


class TacticOut(ORMModel):
    external_id: str
    shortname: str
    name: str
    description: str
    url: str


class TechniqueOut(ORMModel):
    external_id: str
    name: str
    url: str
    parent_id: str | None
    is_subtechnique: bool
    tactics: list[str]
    platforms: list[str]


class TechniqueDetail(TechniqueOut):
    description: str
    revoked: bool
    revoked_by: str | None
    deprecated: bool
    modified: datetime | None
    subtechniques: list[TechniqueOut]
    rules: list[dict]
    alerts_30d: int
