"""Security Overview: one request that summarizes the organization's current state.

Every section comes from real records (Elasticsearch events, PostgreSQL alerts, rules, sources,
worker runs). A section is only computed when the caller has the permission for the underlying
data, so the dashboard never leaks what the matching page would refuse to show.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import redis_client
from app.core.search import get_es
from app.models import (
    Alert,
    DetectionExecution,
    DetectionRule,
    IngestionFailure,
    LogSource,
    SecurityEventBatch,
)
from app.services import attack as attack_service
from app.services import endpoints as endpoint_service
from app.services import events as event_service
from app.services import incidents as incident_service
from app.services import intel as intel_service
from app.services import network as network_service
from app.services import response as response_service
from app.services.alerts import alert_stats
from app.services.events import EventFilters
from app.services.principal import Principal

RANGES: dict[str, timedelta] = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
SILENT_AFTER = timedelta(hours=24)
log = logging.getLogger(__name__)
SEVERITIES = ("critical", "high", "medium", "low")
_INTERVALS = {"5m": timedelta(minutes=5), "1h": timedelta(hours=1), "6h": timedelta(hours=6),
              "1d": timedelta(days=1)}  # fmt: skip
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _buckets(start: datetime, end: datetime, step: timedelta) -> list[datetime]:
    """Bucket starts aligned to the epoch, matching Elasticsearch's fixed_interval buckets."""
    first = _EPOCH + ((start - _EPOCH) // step) * step
    out, cur = [], first
    while cur < end:
        out.append(cur)
        cur += step
    return out


def _seconds(value: Any) -> float | None:
    if value is None:
        return None
    return round(value.total_seconds(), 1) if isinstance(value, timedelta) else float(value)


# --- sections ------------------------------------------------------------------------------


def events_section(
    db: Session, principal: Principal, start: datetime, end: datetime
) -> dict[str, Any]:
    stats = event_service.event_stats(db, principal, EventFilters(start=start, end=end))
    previous = event_service.event_stats(
        db, principal, EventFilters(start=start - (end - start), end=start)
    )
    recent, _, _, _ = event_service.search_events(
        db, principal, EventFilters(start=start, end=end), size=6, cursor=None
    )
    return {
        "total": stats["total"],
        "previous_total": previous["total"],
        "failures": stats["by_outcome"].get("failure", 0),
        "interval": stats["interval"],
        "histogram": stats["histogram"],
        "by_dataset": stats["by_dataset"],
        "top_source_ips": dict(list(stats["top_source_ips"].items())[:5]),
        "top_users": dict(list(stats["top_users"].items())[:5]),
        "recent": recent,
    }


def alerts_section(
    db: Session, principal: Principal, start: datetime, end: datetime, interval: str
) -> dict[str, Any]:
    org = principal.organization_id
    in_range = (Alert.organization_id == org, Alert.created_at >= start, Alert.created_at < end)
    stats = alert_stats(db, principal)

    created_by_sev = dict(
        db.execute(
            select(Alert.severity, func.count()).where(*in_range).group_by(Alert.severity)
        ).all()
    )
    step = _INTERVALS[interval]
    bucket = func.date_bin(step, Alert.created_at, _EPOCH).label("bucket")
    rows = db.execute(
        select(bucket, Alert.severity, func.count())
        .where(*in_range)
        .group_by(bucket, Alert.severity)
    ).all()
    counts: dict[datetime, dict[str, int]] = {}
    for b, sev, n in rows:
        counts.setdefault(b, {})[sev] = n
    histogram = [
        {"timestamp": b, **{s: counts.get(b, {}).get(s, 0) for s in SEVERITIES}}
        for b in _buckets(start, end, step)
    ]

    top_rules = db.execute(
        select(DetectionRule.id, DetectionRule.name, func.count(Alert.id).label("n"))
        .join(Alert, Alert.rule_id == DetectionRule.id)
        .where(*in_range)
        .group_by(DetectionRule.id, DetectionRule.name)
        .order_by(text("n DESC"), DetectionRule.name)
        .limit(5)
    ).all()

    mtta = db.scalar(
        select(func.avg(Alert.acknowledged_at - Alert.created_at)).where(
            *in_range, Alert.acknowledged_at.is_not(None)
        )
    )
    mttr = db.scalar(
        select(func.avg(Alert.resolved_at - Alert.created_at)).where(
            *in_range, Alert.resolved_at.is_not(None)
        )
    )
    recent = db.scalars(
        select(Alert)
        .where(Alert.organization_id == org, Alert.status.in_(("new", "acknowledged")))
        .order_by(Alert.last_seen.desc())
        .limit(6)
    ).all()
    oldest_open = db.scalar(
        select(func.min(Alert.created_at)).where(
            Alert.organization_id == org, Alert.status.in_(("new", "acknowledged"))
        )
    )
    return {
        "open_by_severity": stats["open_by_severity"],
        "by_status": stats["by_status"],
        "unassigned_open": stats["unassigned_open"],
        "escalated_open": stats["escalated_open"],
        "created": sum(created_by_sev.values()),
        "created_by_severity": {s: created_by_sev.get(s, 0) for s in SEVERITIES},
        "histogram": histogram,
        "top_rules": [{"rule_id": r.id, "name": r.name, "count": r.n} for r in top_rules],
        "mean_seconds_to_acknowledge": _seconds(mtta),
        "mean_seconds_to_resolve": _seconds(mttr),
        "oldest_open_at": oldest_open,
        "recent": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "last_seen": a.last_seen,
                "synthetic": a.synthetic,
            }
            for a in recent
        ],
    }


def rules_section(db: Session, principal: Principal) -> dict[str, Any]:
    org = principal.organization_id
    rules = db.scalars(select(DetectionRule).where(DetectionRule.organization_id == org)).all()
    enabled = [r for r in rules if r.is_enabled]
    failing = [r for r in enabled if r.last_run_status == "error"]
    return {
        "total": len(rules),
        "enabled": len(enabled),
        "failing": len(failing),
        "never_run": sum(1 for r in enabled if r.last_run_at is None),
        "failing_rules": [
            {"rule_id": r.id, "name": r.name, "error": (r.last_error or "")[:300]}
            for r in sorted(failing, key=lambda r: r.name)[:5]
        ],
    }


def collection_section(
    db: Session, principal: Principal, start: datetime, end: datetime, now: datetime
) -> dict[str, Any]:
    org = principal.organization_id
    sources = db.scalars(select(LogSource).where(LogSource.organization_id == org)).all()
    active = [s for s in sources if s.is_active]
    silent = [s for s in active if s.last_seen_at is None or now - s.last_seen_at > SILENT_AFTER]
    accepted, failed = db.execute(
        select(
            func.coalesce(func.sum(SecurityEventBatch.accepted), 0),
            func.coalesce(func.sum(SecurityEventBatch.failed), 0),
        ).where(
            SecurityEventBatch.organization_id == org,
            SecurityEventBatch.received_at >= start,
            SecurityEventBatch.received_at < end,
        )
    ).one()
    failures = db.scalar(
        select(func.count()).where(
            IngestionFailure.organization_id == org,
            IngestionFailure.received_at >= start,
            IngestionFailure.received_at < end,
        )
    )
    return {
        "sources_total": len(sources),
        "sources_active": len(active),
        "sources_silent": len(silent),
        "accepted": int(accepted),
        "failed": int(failed),
        "failure_records": failures or 0,
        "silent_sources": [
            {
                "source_id": s.id,
                "name": s.name,
                "source_type": s.source_type,
                "last_seen_at": s.last_seen_at,
            }
            for s in sorted(silent, key=lambda s: s.name)[:5]
        ],  # fmt: skip
    }


def system_section(db: Session, principal: Principal, now: datetime) -> dict[str, Any]:
    """Health of the platform's own parts. Contains no organization data except worker timing."""
    checks: dict[str, str] = {}
    try:
        db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001 - report, never crash the dashboard
        checks["database"] = "unavailable"
    try:
        checks["elasticsearch"] = "ok" if get_es().ping() else "unavailable"
    except Exception:  # noqa: BLE001
        checks["elasticsearch"] = "unavailable"
    if get_settings().redis_url:
        try:
            client = redis_client()
            checks["redis"] = "ok" if client is not None and client.ping() else "unavailable"
        except Exception:  # noqa: BLE001
            checks["redis"] = "unavailable"

    last_run = db.scalar(
        select(func.max(DetectionExecution.started_at)).where(
            DetectionExecution.organization_id == principal.organization_id
        )
    )
    limit = timedelta(seconds=max(90, get_settings().detection_interval_seconds * 3))
    if last_run is None:
        worker = "never_run"
    elif now - last_run > limit:
        worker = "stale"
    else:
        worker = "ok"
    checks["detection_worker"] = worker
    return {"checks": checks, "worker_last_run_at": last_run}


# --- entry point ---------------------------------------------------------------------------


def overview(
    db: Session, principal: Principal, range_id: str, now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    span = RANGES[range_id]
    start, end = now - span, now
    interval = event_service._interval(start, end)  # noqa: SLF001 - same buckets as events

    result: dict[str, Any] = {
        "range": range_id,
        "start": start,
        "end": end,
        "interval": interval,
        "generated_at": now,
        "events": None,
        "alerts": None,
        "rules": None,
        "collection": None,
        "endpoints": None,
        "network": None,
        "incidents": None,
        "intel": None,
        "mitre": None,
        "response": None,
        "system": system_section(db, principal, now),
        "unavailable": [],
    }
    if principal.has("events:read"):
        try:
            result["events"] = events_section(db, principal, start, end)
        except Exception:  # noqa: BLE001 - one broken source must not blank the dashboard
            log.warning("dashboard events section unavailable", exc_info=True)
            result["unavailable"].append("events")
    if principal.has("alerts:read"):
        result["alerts"] = alerts_section(db, principal, start, end, interval)
    if principal.has("rules:read"):
        result["rules"] = rules_section(db, principal)
    if principal.has("sources:read"):
        result["collection"] = collection_section(db, principal, start, end, now)
    if principal.has("endpoints:read"):
        result["endpoints"] = endpoint_service.endpoint_counts(db, principal.organization_id)
    if principal.has("network:read"):
        try:
            net = network_service.overview(db, principal, range_id, now=now)
            result["network"] = {
                "events": net["events"],
                "bytes": net["bytes"],
                "ids_alerts": net["ids_alerts"],
                "dns_failed": net["dns_failed"],
                "top_signatures": dict(list(net["ids_signatures"].items())[:5]),
            }
        except Exception:  # noqa: BLE001
            log.warning("dashboard network section unavailable", exc_info=True)
            result["unavailable"].append("network")
    if principal.has("incidents:read"):
        result["incidents"] = incident_service.stats(db, principal.organization_id)
    if principal.has("intel:read"):
        intel = intel_service.stats(db, principal)
        result["intel"] = {
            "active": intel["active"],
            "with_hits": intel["with_hits"],
            "unverified": intel["by_status"]["unverified"],
            "feeds": intel["feeds"],
            "feeds_failing": intel["feeds_failing"],
        }
    if principal.has("mitre:read") and principal.has("rules:read"):
        result["mitre"] = attack_service.dashboard(db, principal)
    if principal.has("response:read"):
        result["response"] = response_service.waiting_counts(db, principal.organization_id)
    return result
