"""Security event search and statistics (Elasticsearch), always scoped to one organization."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from elasticsearch import ApiError, NotFoundError, TransportError
from sqlalchemy.orm import Session

from app.core.errors import AppError, bad_request, not_found
from app.core.search import get_es, index_pattern
from app.models import Organization
from app.services.principal import Principal

MAX_TOTAL = 10_000


@dataclass
class EventFilters:
    q: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    dataset: str | None = None
    category: str | None = None
    outcome: str | None = None
    action: str | None = None
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    source_id: str | None = None
    origin: str | None = None


def _org(db: Session, principal: Principal) -> Organization:
    org = db.get(Organization, principal.organization_id)
    if org is None:
        raise not_found("Organization")
    return org


def _query(principal: Principal, f: EventFilters) -> dict[str, Any]:
    # The organization filter is redundant with the per-organization index pattern on purpose
    # (defence in depth for tenant isolation).
    filters: list[dict[str, Any]] = [{"term": {"organization.id": str(principal.organization_id)}}]
    if f.start or f.end:
        rng: dict[str, str] = {}
        if f.start:
            rng["gte"] = f.start.isoformat()
        if f.end:
            rng["lt"] = f.end.isoformat()
        filters.append({"range": {"@timestamp": rng}})
    for field, value in (
        ("event.dataset", f.dataset), ("event.category", f.category),
        ("event.outcome", f.outcome), ("event.action", f.action), ("host.name", f.host),
        ("user.name", f.user), ("observer.source_id", f.source_id),
        ("event.dataset_origin", f.origin),
    ):  # fmt: skip
        if value:
            filters.append({"term": {field: value}})
    if f.source_ip:
        filters.append({"term": {"source.ip": f.source_ip}})
    must: list[dict[str, Any]] = []
    if f.q:
        must.append({
            "simple_query_string": {
                "query": f.q,
                "fields": ["message", "process.command_line", "user.name", "host.name"],
                "default_operator": "and",
                "lenient": True,
            }
        })  # fmt: skip
    return {"bool": {"filter": filters, "must": must}}


def _encode_cursor(sort: list[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(sort).encode()).decode()


def _decode_cursor(cursor: str) -> list[Any]:
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor.encode()))
    except (ValueError, json.JSONDecodeError) as exc:
        raise bad_request("Invalid cursor", "invalid_cursor") from exc
    if not isinstance(value, list) or len(value) != 2:
        raise bad_request("Invalid cursor", "invalid_cursor")
    return value


def _search(**kwargs: Any) -> dict[str, Any]:
    try:
        return get_es().search(ignore_unavailable=True, allow_no_indices=True, **kwargs).body
    except ApiError as exc:
        if exc.status_code == 400:
            raise bad_request("Invalid search query", "invalid_query") from exc
        raise AppError(
            503, "search_unavailable", "Event search is temporarily unavailable"
        ) from exc
    except TransportError as exc:
        raise AppError(
            503, "search_unavailable", "Event search is temporarily unavailable"
        ) from exc


def search_events(
    db: Session, principal: Principal, f: EventFilters, size: int, cursor: str | None
) -> tuple[list[dict[str, Any]], int, bool, str | None]:
    org = _org(db, principal)
    body: dict[str, Any] = {
        "query": _query(principal, f),
        "sort": [{"@timestamp": "desc"}, {"event.id": "desc"}],
        "size": size,
        "track_total_hits": MAX_TOTAL,
    }
    if cursor:
        body["search_after"] = _decode_cursor(cursor)
    result = _search(index=index_pattern(org.slug), **body)
    hits = result["hits"]["hits"]
    total = result["hits"]["total"]
    items = [h["_source"] for h in hits]
    next_cursor = _encode_cursor(hits[-1]["sort"]) if len(hits) == size else None
    return items, int(total["value"]), total["relation"] == "eq", next_cursor


def get_event(db: Session, principal: Principal, event_id: str) -> dict[str, Any]:
    org = _org(db, principal)
    result = _search(
        index=index_pattern(org.slug),
        query={"bool": {"filter": [
            {"term": {"event.id": event_id}},
            {"term": {"organization.id": str(principal.organization_id)}},
        ]}},
        size=1,
    )  # fmt: skip
    hits = result["hits"]["hits"]
    if not hits:
        raise not_found("Event")
    return hits[0]["_source"]


def get_events_by_ids(db: Session, principal: Principal, ids: list[str]) -> list[dict[str, Any]]:
    """Events by id (for alert evidence), oldest first. Unknown ids are skipped."""
    if not ids:
        return []
    org = _org(db, principal)
    result = _search(
        index=index_pattern(org.slug),
        query={"bool": {"filter": [
            {"terms": {"event.id": ids[:200]}},
            {"term": {"organization.id": str(principal.organization_id)}},
        ]}},
        sort=[{"@timestamp": "asc"}],
        size=min(len(ids), 200),
    )  # fmt: skip
    return [h["_source"] for h in result["hits"]["hits"]]


def _interval(start: datetime, end: datetime) -> str:
    span = end - start
    if span <= timedelta(hours=6):
        return "5m"
    if span <= timedelta(days=2):
        return "1h"
    if span <= timedelta(days=14):
        return "6h"
    return "1d"


def _terms(result: dict[str, Any], name: str) -> dict[str, int]:
    return {b["key"]: b["doc_count"] for b in result["aggregations"][name]["buckets"]}


def event_stats(db: Session, principal: Principal, f: EventFilters) -> dict[str, Any]:
    org = _org(db, principal)
    end = f.end or datetime.now(UTC)
    start = f.start or end - timedelta(hours=24)
    f.start, f.end = start, end
    interval = _interval(start, end)
    result = _search(
        index=index_pattern(org.slug),
        query=_query(principal, f),
        size=0,
        track_total_hits=True,
        aggs={
            "histogram": {"date_histogram": {
                "field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                "extended_bounds": {"min": start.isoformat(), "max": end.isoformat()},
            }},
            "by_category": {"terms": {"field": "event.category", "size": 10}},
            "by_outcome": {"terms": {"field": "event.outcome", "size": 5}},
            "by_dataset": {"terms": {"field": "event.dataset", "size": 10}},
            "top_source_ips": {"terms": {"field": "source.ip", "size": 10}},
            "top_users": {"terms": {"field": "user.name", "size": 10}},
        },
    )  # fmt: skip
    if "aggregations" not in result:  # no indices yet
        return {
            "total": 0,
            "histogram": [],
            "interval": interval,
            "by_category": {},
            "by_outcome": {},
            "by_dataset": {},
            "top_source_ips": {},
            "top_users": {},
        }
    return {
        "total": result["hits"]["total"]["value"],
        "interval": interval,
        "histogram": [
            {"timestamp": datetime.fromtimestamp(b["key"] / 1000, UTC), "count": b["doc_count"]}
            for b in result["aggregations"]["histogram"]["buckets"]
        ],
        "by_category": _terms(result, "by_category"),
        "by_outcome": _terms(result, "by_outcome"),
        "by_dataset": _terms(result, "by_dataset"),
        "top_source_ips": _terms(result, "top_source_ips"),
        "top_users": _terms(result, "top_users"),
    }


__all__ = ["EventFilters", "NotFoundError", "event_stats", "get_event", "search_events"]
