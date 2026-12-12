"""Detection rule definitions and alert API schemas.

A rule definition is stored as JSON. It is validated here so that only known event fields and
supported operators reach Elasticsearch (no raw query DSL is accepted from users).
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.search import EVENT_MAPPINGS
from app.schemas.common import ORMModel, StrictModel

Severity = Literal["low", "medium", "high", "critical"]
Resolution = Literal["true_positive", "false_positive", "benign", "duplicate"]


def _leaf_fields(props: dict[str, Any], prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    for name, spec in props.items():
        path = f"{prefix}{name}"
        if "properties" in spec:
            out.update(_leaf_fields(spec["properties"], f"{path}."))
        elif "type" in spec and spec["type"] != "object":
            out[path] = spec["type"]
    return out


FIELD_TYPES: dict[str, str] = _leaf_fields(EVENT_MAPPINGS["properties"])
FIELD_TYPES.pop("log.original", None)  # not indexed
DYNAMIC_PREFIXES = ("labels.", "sentinel.")
TEXT_FIELDS = {f for f, t in FIELD_TYPES.items() if t == "text"}
IP_FIELDS = {f for f, t in FIELD_TYPES.items() if t == "ip"}
NUMERIC_FIELDS = {f for f, t in FIELD_TYPES.items() if t in ("integer", "long")}
DATE_FIELDS = {f for f, t in FIELD_TYPES.items() if t == "date"}


def field_type(field: str) -> str | None:
    if field in FIELD_TYPES:
        return FIELD_TYPES[field]
    if field.startswith(DYNAMIC_PREFIXES) and all(
        part and part.replace("_", "").isalnum() for part in field.split(".")
    ):
        return "keyword"
    return None


def check_field(field: str, *, groupable: bool = False) -> str:
    ftype = field_type(field)
    if ftype is None:
        raise ValueError(f"unknown field '{field}'")
    if groupable and (ftype in ("text", "date")):
        raise ValueError(f"field '{field}' cannot be used for grouping")
    return field


Operator = Literal[
    "eq",
    "neq",
    "in",
    "not_in",
    "exists",
    "missing",
    "contains",
    "prefix",
    "cidr",
    "gte",
    "lte",
    "phrase",
]

Scalar = str | int | float | bool


class Condition(StrictModel):
    field: str = Field(max_length=100)
    op: Operator = "eq"
    value: Scalar | list[Scalar] | None = None

    @model_validator(mode="after")
    def _validate(self) -> Condition:
        ftype = field_type(self.field)
        if ftype is None:
            raise ValueError(f"unknown field '{self.field}'")
        op, value = self.op, self.value
        if op in ("exists", "missing"):
            if value is not None:
                raise ValueError(f"'{op}' takes no value")
            return self
        if value is None:
            raise ValueError(f"'{op}' needs a value")
        if op in ("in", "not_in"):
            if not isinstance(value, list) or not 1 <= len(value) <= 200:
                raise ValueError(f"'{op}' needs a list of 1 to 200 values")
        elif isinstance(value, list):
            raise ValueError(f"'{op}' takes a single value")
        if op == "phrase" and ftype != "text":
            raise ValueError("'phrase' works only on text fields (message, process.command_line)")
        if ftype == "text" and op not in (
            "phrase",
            "eq",
            "contains",
            "prefix",
            "exists",
            "missing",
            "in",
            "neq",
            "not_in",
        ):
            raise ValueError(f"'{op}' is not supported on text field '{self.field}'")
        if self.field == "message" and op != "phrase" and op not in ("exists", "missing"):
            raise ValueError("use 'phrase' to search the message field")
        if op == "cidr":
            if ftype != "ip":
                raise ValueError("'cidr' works only on IP fields")
            try:
                ipaddress.ip_network(str(value), strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR '{value}'") from exc
        if op in ("gte", "lte") and ftype not in ("integer", "long", "date"):
            raise ValueError(f"'{op}' works only on numeric or date fields")
        if op in ("contains", "prefix") and (ftype not in ("keyword", "text")):
            raise ValueError(f"'{op}' works only on text-like fields")
        if isinstance(value, str) and len(value) > 500:
            raise ValueError("value is too long")
        return self


class Selection(StrictModel):
    """Which events a rule looks at: all `all` conditions AND at least one `any` condition."""

    datasets: list[str] = Field(default_factory=list, max_length=10)
    all: list[Condition] = Field(default_factory=list, max_length=20)
    any: list[Condition] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _not_empty(self) -> Selection:
        if not (self.datasets or self.all or self.any):
            raise ValueError("a selection needs at least one dataset or condition")
        return self


def _group_fields(v: list[str]) -> list[str]:
    for f in v:
        check_field(f, groupable=True)
    if len(set(v)) != len(v):
        raise ValueError("group_by fields must be unique")
    return v


class MatchDefinition(StrictModel):
    type: Literal["match"]
    selection: Selection
    group_by: list[str] = Field(default_factory=list, max_length=4)

    _check_group = field_validator("group_by")(_group_fields)


class ThresholdDefinition(StrictModel):
    type: Literal["threshold"]
    selection: Selection
    group_by: list[str] = Field(min_length=1, max_length=4)
    threshold: int = Field(ge=2, le=100_000)
    window_minutes: int = Field(ge=1, le=1440)
    distinct_field: str | None = None

    _check_group = field_validator("group_by")(_group_fields)

    @field_validator("distinct_field")
    @classmethod
    def _distinct(cls, v: str | None) -> str | None:
        return check_field(v, groupable=True) if v else v


class SequenceStep(StrictModel):
    name: str = Field(min_length=1, max_length=60)
    selection: Selection
    min_count: int = Field(default=1, ge=1, le=1000)


class SequenceDefinition(StrictModel):
    type: Literal["sequence"]
    group_by: list[str] = Field(min_length=1, max_length=4)
    steps: list[SequenceStep] = Field(min_length=2, max_length=5)
    window_minutes: int = Field(ge=1, le=1440)

    _check_group = field_validator("group_by")(_group_fields)


class NewValueDefinition(StrictModel):
    """Alert when `entity_field` is seen with a `value_field` value never seen before for it."""

    type: Literal["new_value"]
    selection: Selection
    entity_field: str
    value_field: str
    history_days: int = Field(default=30, ge=1, le=90)
    min_history_events: int = Field(default=3, ge=0, le=10_000)

    @model_validator(mode="after")
    def _fields(self) -> NewValueDefinition:
        check_field(self.entity_field, groupable=True)
        check_field(self.value_field, groupable=True)
        if self.entity_field == self.value_field:
            raise ValueError("entity_field and value_field must differ")
        return self


IndicatorType = Literal["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"]


class IndicatorMatchDefinition(StrictModel):
    """Alert when a new event contains an active threat-intelligence indicator (IP, domain, URL
    or file hash). One alert per indicator value; repeats merge into it."""

    type: Literal["indicator_match"]
    indicator_types: list[IndicatorType] = Field(
        default_factory=lambda: ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"],
        min_length=1,
    )
    min_confidence: int = Field(default=50, ge=0, le=100)
    include_unverified: bool = True


RuleDefinition = Annotated[
    MatchDefinition
    | ThresholdDefinition
    | SequenceDefinition
    | NewValueDefinition
    | IndicatorMatchDefinition,
    Field(discriminator="type"),
]


class _DefinitionHolder(BaseModel):
    definition: RuleDefinition


def parse_definition(data: dict[str, Any]) -> Any:
    return _DefinitionHolder.model_validate({"definition": data}).definition


# ------------------------------------------------------------------ rules API


class RuleCreate(StrictModel):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=4000)
    severity: Severity
    risk_score: int = Field(default=50, ge=0, le=100)
    definition: RuleDefinition
    is_enabled: bool = True
    change_note: str = Field(default="Initial version", max_length=500)


class RuleUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=3, max_length=120)
    description: str | None = Field(default=None, max_length=4000)
    severity: Severity | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    definition: RuleDefinition | None = None
    is_enabled: bool | None = None
    change_note: str = Field(default="", max_length=500)


class RuleOut(ORMModel):
    id: uuid.UUID
    name: str
    description: str
    rule_type: str
    severity: str
    risk_score: int
    definition: dict[str, Any]
    is_enabled: bool
    current_version: int
    builtin_key: str | None
    last_run_at: datetime | None
    last_run_status: str | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime
    attack_techniques: list[str] = Field(default_factory=list)


class RuleVersionOut(ORMModel):
    version: int
    name: str
    description: str
    severity: str
    risk_score: int
    definition: dict[str, Any]
    change_note: str
    created_by: uuid.UUID | None
    created_at: datetime


class ExecutionOut(ORMModel):
    id: uuid.UUID
    rule_version: int
    started_at: datetime
    finished_at: datetime
    window_start: datetime | None
    window_end: datetime
    status: str
    events_scanned: int
    matches: int
    alerts_created: int
    error: str | None


class RuleTestRequest(StrictModel):
    definition: RuleDefinition
    start: datetime | None = None
    end: datetime | None = None


class MatchOut(BaseModel):
    group: dict[str, Any]
    count: int
    first_seen: datetime
    last_seen: datetime
    event_ids: list[str]
    summary: str


class RuleTestResult(BaseModel):
    start: datetime
    end: datetime
    events_scanned: int
    matches: list[MatchOut]
    truncated: bool


class FieldInfo(BaseModel):
    field: str
    type: str


# ------------------------------------------------------------------ alerts API


class AlertOut(ORMModel):
    id: uuid.UUID
    rule_id: uuid.UUID
    rule_version: int
    title: str
    severity: str
    risk_score: int
    status: str
    resolution: str | None
    group_values: dict[str, Any]
    match_count: int
    event_count: int
    evidence_event_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    assignee_id: uuid.UUID | None
    suppression_id: uuid.UUID | None
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    escalated_at: datetime | None
    synthetic: bool
    attack_techniques: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class AlertHistoryOut(ORMModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    kind: str
    from_status: str | None
    to_status: str | None
    comment: str
    details: dict[str, Any]
    created_at: datetime


class AlertDetail(AlertOut):
    rule_name: str
    rule_description: str
    rule_type: str
    assignee_name: str | None
    history: list[AlertHistoryOut]
    incidents: list[dict[str, Any]] = Field(
        default_factory=list, description="Incidents this alert is linked to (incidents:read)."
    )


class AlertComment(StrictModel):
    comment: str = Field(default="", max_length=4000)


class AlertResolve(StrictModel):
    resolution: Resolution
    comment: str = Field(default="", max_length=4000)


class AlertAssign(StrictModel):
    assignee_id: uuid.UUID | None


class AlertSuppress(StrictModel):
    reason: str = Field(min_length=3, max_length=500)
    expires_in_hours: int | None = Field(default=None, ge=1, le=24 * 365)
    all_rules: bool = False


class AlertStats(BaseModel):
    by_status: dict[str, int]
    open_by_severity: dict[str, int]
    unassigned_open: int
    escalated_open: int


class SuppressionCreate(StrictModel):
    rule_id: uuid.UUID | None = None
    conditions: dict[str, str] = Field(min_length=1, max_length=8)
    reason: str = Field(min_length=3, max_length=500)
    expires_in_hours: int | None = Field(default=None, ge=1, le=24 * 365)

    @field_validator("conditions")
    @classmethod
    def _conditions(cls, v: dict[str, str]) -> dict[str, str]:
        for f, value in v.items():
            check_field(f, groupable=True)
            if f in IP_FIELDS:
                try:
                    ipaddress.ip_network(value, strict=False)
                except ValueError as exc:
                    raise ValueError(f"'{value}' is not an IP address or CIDR") from exc
            if not value or len(value) > 255:
                raise ValueError("condition values must be 1 to 255 characters")
        return v


class SuppressionOut(ORMModel):
    id: uuid.UUID
    rule_id: uuid.UUID | None
    conditions: dict[str, str]
    reason: str
    expires_at: datetime | None
    is_active: bool
    created_by: uuid.UUID | None
    created_at: datetime


class NotificationOut(ORMModel):
    id: uuid.UUID
    kind: str
    title: str
    body: str
    link: str
    read_at: datetime | None
    created_at: datetime


class NotificationList(BaseModel):
    items: list[NotificationOut]
    unread: int
