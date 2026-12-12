"""Network Monitoring: aggregations over network events (firewall, Zeek, Suricata, agents
tailing those logs). Metadata only; no packet payloads are stored."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.search import index_pattern
from app.services import events as event_service
from app.services.principal import Principal

RANGES = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7),
          "30d": timedelta(days=30)}  # fmt: skip
NETWORK_DATASETS = ("firewall", "zeek", "suricata")


def _terms(aggs: dict[str, Any], name: str, value: str | None = None) -> dict[str, int]:
    buckets = aggs.get(name, {}).get("buckets", [])
    if value:
        return {str(b["key"]): int(b[value]["value"] or 0) for b in buckets}
    return {str(b["key"]): int(b["doc_count"]) for b in buckets}


def overview(
    db: Session, principal: Principal, range_id: str, now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    start = now - RANGES[range_id]
    org = event_service._org(db, principal)  # noqa: SLF001 - shared tenant lookup
    interval = event_service._interval(start, now)  # noqa: SLF001
    org_filter = {"term": {"organization.id": str(principal.organization_id)}}
    time_filter = {"range": {"@timestamp": {"gte": start.isoformat(), "lt": now.isoformat()}}}
    network = {"bool": {"should": [
        {"term": {"event.category": "network"}},
        {"terms": {"event.dataset": list(NETWORK_DATASETS)}},
    ], "minimum_should_match": 1}}  # fmt: skip
    alerts = {"term": {"event.kind": "alert"}}
    dns = {"exists": {"field": "dns.question.name"}}

    result = event_service._search(  # noqa: SLF001
        index=index_pattern(org.slug),
        size=0,
        track_total_hits=True,
        query={"bool": {"filter": [org_filter, time_filter, network]}},
        aggs={
            "histogram": {"date_histogram": {
                "field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                "extended_bounds": {"min": start.isoformat(), "max": now.isoformat()},
            }},
            "bytes": {"sum": {"field": "network.bytes"}},
            "by_dataset": {"terms": {"field": "event.dataset", "size": 10}},
            "protocols": {"terms": {"field": "network.protocol", "size": 10}},
            "transports": {"terms": {"field": "network.transport", "size": 5}},
            "top_talkers": {"terms": {"field": "source.ip", "size": 10,
                                      "order": {"bytes": "desc"}},
                            "aggs": {"bytes": {"sum": {"field": "network.bytes"}}}},
            "top_sources": {"terms": {"field": "source.ip", "size": 10}},
            "top_destinations": {"terms": {"field": "destination.ip", "size": 10}},
            "top_ports": {"terms": {"field": "destination.port", "size": 10}},
            "blocked": {"filter": {"term": {"event.action": "blocked"}}},
            "dns": {"filter": dns, "aggs": {
                "domains": {"terms": {"field": "dns.question.name", "size": 10}},
                "failed": {"filter": {"terms": {"dns.response_code": ["NXDOMAIN", "SERVFAIL"]}}},
            }},
            "ids": {"filter": alerts, "aggs": {
                "signatures": {"terms": {"field": "rule.name", "size": 10}},
                "severity": {"terms": {"field": "event.severity", "size": 5}},
                "histogram": {"date_histogram": {
                    "field": "@timestamp", "fixed_interval": interval, "min_doc_count": 0,
                    "extended_bounds": {"min": start.isoformat(), "max": now.isoformat()},
                }},
            }},
            "tls": {"terms": {"field": "tls.client.server_name", "size": 10}},
        },
    )  # fmt: skip
    aggs = result.get("aggregations")
    if not aggs:  # no event index yet
        return _empty(range_id, start, now, interval)
    ids = aggs["ids"]
    return {
        "range": range_id,
        "start": start,
        "end": now,
        "interval": interval,
        "events": result["hits"]["total"]["value"],
        "bytes": int(aggs["bytes"]["value"] or 0),
        "blocked": aggs["blocked"]["doc_count"],
        "dns_queries": aggs["dns"]["doc_count"],
        "dns_failed": aggs["dns"]["failed"]["doc_count"],
        "ids_alerts": ids["doc_count"],
        "histogram": [
            {"timestamp": datetime.fromtimestamp(b["key"] / 1000, UTC), "count": b["doc_count"]}
            for b in aggs["histogram"]["buckets"]
        ],
        "ids_histogram": [
            {"timestamp": datetime.fromtimestamp(b["key"] / 1000, UTC), "count": b["doc_count"]}
            for b in ids["histogram"]["buckets"]
        ],
        "by_dataset": _terms(aggs, "by_dataset"),
        "protocols": _terms(aggs, "protocols"),
        "transports": _terms(aggs, "transports"),
        "top_talkers_bytes": {k: v for k, v in _terms(aggs, "top_talkers", "bytes").items() if v},
        "top_sources": _terms(aggs, "top_sources"),
        "top_destinations": _terms(aggs, "top_destinations"),
        "top_ports": _terms(aggs, "top_ports"),
        "top_domains": _terms(aggs["dns"], "domains"),
        "ids_signatures": _terms(ids, "signatures"),
        "ids_by_severity": _terms(ids, "severity"),
        "tls_server_names": _terms(aggs, "tls"),
    }


def _empty(range_id: str, start: datetime, end: datetime, interval: str) -> dict[str, Any]:
    return {
        "range": range_id, "start": start, "end": end, "interval": interval, "events": 0,
        "bytes": 0, "blocked": 0, "dns_queries": 0, "dns_failed": 0, "ids_alerts": 0,
        "histogram": [], "ids_histogram": [], "by_dataset": {}, "protocols": {},
        "transports": {}, "top_talkers_bytes": {}, "top_sources": {}, "top_destinations": {},
        "top_ports": {}, "top_domains": {}, "ids_signatures": {}, "ids_by_severity": {},
        "tls_server_names": {},
    }  # fmt: skip
