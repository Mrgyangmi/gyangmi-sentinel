import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

from app.schemas.events import HistogramBucket


class AlertBucket(BaseModel):
    timestamp: datetime
    critical: int
    high: int
    medium: int
    low: int


class RuleCount(BaseModel):
    rule_id: uuid.UUID
    name: str
    count: int


class RecentAlert(BaseModel):
    id: uuid.UUID
    title: str
    severity: str
    status: str
    last_seen: datetime
    synthetic: bool


class EventsSection(BaseModel):
    total: int
    previous_total: int
    failures: int
    interval: str
    histogram: list[HistogramBucket]
    by_dataset: dict[str, int]
    top_source_ips: dict[str, int]
    top_users: dict[str, int]
    recent: list[dict[str, Any]]


class AlertsSection(BaseModel):
    open_by_severity: dict[str, int]
    by_status: dict[str, int]
    unassigned_open: int
    escalated_open: int
    created: int
    created_by_severity: dict[str, int]
    histogram: list[AlertBucket]
    top_rules: list[RuleCount]
    mean_seconds_to_acknowledge: float | None
    mean_seconds_to_resolve: float | None
    oldest_open_at: datetime | None
    recent: list[RecentAlert]


class FailingRule(BaseModel):
    rule_id: uuid.UUID
    name: str
    error: str


class RulesSection(BaseModel):
    total: int
    enabled: int
    failing: int
    never_run: int
    failing_rules: list[FailingRule]


class SilentSource(BaseModel):
    source_id: uuid.UUID
    name: str
    source_type: str
    last_seen_at: datetime | None


class CollectionSection(BaseModel):
    sources_total: int
    sources_active: int
    sources_silent: int
    accepted: int
    failed: int
    failure_records: int
    silent_sources: list[SilentSource]


class SystemSection(BaseModel):
    checks: dict[str, str]
    worker_last_run_at: datetime | None


class EndpointsSection(BaseModel):
    total: int
    online: int
    offline: int
    revoked: int


class NetworkSection(BaseModel):
    events: int
    bytes: int
    ids_alerts: int
    dns_failed: int
    top_signatures: dict[str, int]


class IncidentsSection(BaseModel):
    open: int
    unassigned_open: int
    open_by_severity: dict[str, int]
    by_status: dict[str, int]
    mean_seconds_to_resolve: float | None


class IntelSection(BaseModel):
    active: int
    with_hits: int
    unverified: int
    feeds: int
    feeds_failing: int


class MitreTopTechnique(BaseModel):
    id: str
    name: str | None
    alerts: int


class MitreSection(BaseModel):
    loaded: bool
    version: str | None
    techniques_covered: int
    techniques_total: int
    top_alert_techniques: list[MitreTopTechnique]


class ResponseSection(BaseModel):
    awaiting_approval: int
    waiting_manual: int


class Overview(BaseModel):
    range: Literal["24h", "7d", "30d"]
    start: datetime
    end: datetime
    interval: str
    generated_at: datetime
    events: EventsSection | None
    alerts: AlertsSection | None
    rules: RulesSection | None
    collection: CollectionSection | None
    endpoints: EndpointsSection | None
    network: NetworkSection | None
    incidents: IncidentsSection | None = None
    intel: IntelSection | None = None
    mitre: MitreSection | None = None
    response: ResponseSection | None = None
    system: SystemSection
    unavailable: list[str]
