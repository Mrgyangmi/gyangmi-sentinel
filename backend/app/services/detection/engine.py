"""Detection engine: turns validated rule definitions into Elasticsearch queries and finds
matches.

Two scanning modes share one implementation:

* **scheduled** — "new" events are those *ingested* in (checkpoint, now]. Using ingestion time
  means late-arriving logs are still evaluated. Windows (threshold, sequence) are measured on
  the event's own `@timestamp`.
* **test** — "new" events are those whose `@timestamp` is in [start, end]; nothing is stored.

A match is an indicator for an analyst to review, not proof that an attack happened.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.core.config import get_settings
from app.core.search import get_es
from app.schemas.detection import (
    IP_FIELDS,
    TEXT_FIELDS,
    Condition,
    IndicatorMatchDefinition,
    MatchDefinition,
    NewValueDefinition,
    Selection,
    SequenceDefinition,
    ThresholdDefinition,
)

MAX_GROUPS = 500
MAX_EVIDENCE = 50


@dataclass
class Match:
    group: dict[str, Any]
    count: int
    first_seen: datetime
    last_seen: datetime
    event_ids: list[str]
    summary: str
    synthetic: bool = False


@dataclass
class ScanResult:
    events_scanned: int = 0
    matches: list[Match] = field(default_factory=list)
    truncated: bool = False


@dataclass
class Scope:
    organization_id: str
    index: str
    # Range on the "new events" axis: event.ingested (scheduled) or @timestamp (test).
    new_field: str
    new_start: datetime | None
    new_end: datetime
    # Only for indicator_match rules: family -> value -> IndicatorRef (see services.intel).
    indicators: dict[str, dict[str, Any]] | None = None


# ------------------------------------------------------------------ query building


def _wildcard_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _keyword(field: str) -> str:
    return f"{field}.keyword" if field in TEXT_FIELDS and field != "message" else field


def condition_query(c: Condition) -> tuple[dict[str, Any], bool]:
    """Returns (query, negate)."""
    f, op, v = c.field, c.op, c.value
    if op == "exists":
        return {"exists": {"field": f}}, False
    if op == "missing":
        return {"exists": {"field": f}}, True
    if op == "phrase":
        return {"match_phrase": {f: str(v)}}, False
    kf = _keyword(f)
    if op in ("eq", "neq"):
        return {"term": {kf: v}}, op == "neq"
    if op in ("in", "not_in"):
        return {"terms": {kf: v}}, op == "not_in"
    if op == "contains":
        pattern = f"*{_wildcard_escape(str(v))}*"
        return {"wildcard": {kf: {"value": pattern, "case_insensitive": True}}}, False
    if op == "prefix":
        return {"prefix": {kf: {"value": str(v), "case_insensitive": True}}}, False
    if op == "cidr":
        return {"term": {f: str(v)}}, False
    if op in ("gte", "lte"):
        return {"range": {f: {op: v}}}, False
    raise ValueError(f"unsupported operator {op}")  # pragma: no cover - schema prevents it


def selection_query(sel: Selection) -> dict[str, Any]:
    must: list[dict[str, Any]] = []
    must_not: list[dict[str, Any]] = []
    if sel.datasets:
        must.append({"terms": {"event.dataset": sel.datasets}})
    for c in sel.all:
        q, neg = condition_query(c)
        (must_not if neg else must).append(q)
    bool_q: dict[str, Any] = {"filter": must, "must_not": must_not}
    if sel.any:
        should = []
        for c in sel.any:
            q, neg = condition_query(c)
            should.append({"bool": {"must_not": [q]}} if neg else q)
        bool_q["should"] = should
        bool_q["minimum_should_match"] = 1
    return {"bool": bool_q}


def _base_filters(scope: Scope) -> list[dict[str, Any]]:
    return [{"term": {"organization.id": scope.organization_id}}]


def _new_range(scope: Scope) -> dict[str, Any]:
    rng: dict[str, str] = {"lte": scope.new_end.isoformat()}
    if scope.new_start is not None:
        rng["gt"] = scope.new_start.isoformat()
    return {"range": {scope.new_field: rng}}


def _group_filters(group: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"term": {_keyword(k): v}} for k, v in group.items()]


def _time_range(start: datetime, end: datetime) -> dict[str, Any]:
    return {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}


def _search(scope: Scope, **kwargs: Any) -> dict[str, Any]:
    return (
        get_es()
        .search(index=scope.index, ignore_unavailable=True, allow_no_indices=True, **kwargs)
        .body
    )


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _get(source: dict[str, Any], dotted: str) -> Any:
    cur: Any = source
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _hashable(value: Any) -> Any:
    return json.dumps(value, sort_keys=True) if isinstance(value, (list, dict)) else value


_FETCH_FIELDS = ["@timestamp", "event.id", "event.ingested", "event.dataset_origin"]


def _fetch(
    scope: Scope,
    query: dict[str, Any],
    extra_fields: list[str] | None = None,
    size: int | None = None,
) -> tuple[list[dict[str, Any]], int]:
    limit = size or get_settings().detection_max_events_per_query
    body = _search(
        scope,
        query=query,
        sort=[{"@timestamp": "asc"}, {"event.id": "asc"}],
        size=limit,
        source=_FETCH_FIELDS + (extra_fields or []),
        track_total_hits=True,
    )
    hits = [h["_source"] for h in body["hits"]["hits"]]
    return hits, body["hits"]["total"]["value"]


def _groups(scope: Scope, query: dict[str, Any], fields: list[str]) -> tuple[list[dict], int, bool]:
    """Distinct group values among new events, with first/last @timestamp per group."""
    sources = [{f: {"terms": {"field": _keyword(f)}}} for f in fields]
    groups: list[dict[str, Any]] = []
    after: dict[str, Any] | None = None
    total = 0
    truncated = False
    while True:
        comp: dict[str, Any] = {"size": 200, "sources": sources}
        if after:
            comp["after"] = after
        body = _search(
            scope,
            query=query,
            size=0,
            track_total_hits=True,
            aggs={
                "g": {
                    "composite": comp,
                    "aggs": {
                        "first": {"min": {"field": "@timestamp"}},
                        "last": {"max": {"field": "@timestamp"}},
                    },
                }
            },
        )
        total = body["hits"]["total"]["value"]
        agg = body["aggregations"]["g"]
        for b in agg["buckets"]:
            groups.append(
                {
                    "group": b["key"],
                    "count": b["doc_count"],
                    "first": _parse_ts(b["first"]["value_as_string"]),
                    "last": _parse_ts(b["last"]["value_as_string"]),
                }
            )
        after = agg.get("after_key")
        if not after or not agg["buckets"]:
            break
        if len(groups) >= MAX_GROUPS:
            truncated = True
            break
    return groups, total, truncated


def _combine(*queries: dict[str, Any]) -> dict[str, Any]:
    return {"bool": {"filter": list(queries)}}


def _is_synthetic(hits: list[dict[str, Any]]) -> bool:
    return bool(hits) and all(_get(h, "event.dataset_origin") == "synthetic" for h in hits)


def _is_new(hit: dict[str, Any], scope: Scope) -> bool:
    if scope.new_start is None:
        return True
    value = _get(hit, scope.new_field)
    return value is not None and scope.new_start < _parse_ts(value) <= scope.new_end


def _describe(group: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in group.items()) or "all matching events"


# ------------------------------------------------------------------ rule types


def scan_match(d: MatchDefinition, scope: Scope) -> ScanResult:
    query = _combine(*_base_filters(scope), _new_range(scope), selection_query(d.selection))
    hits, total = _fetch(scope, query, extra_fields=d.group_by)
    result = ScanResult(events_scanned=total, truncated=total > len(hits))
    grouped: dict[tuple, list[dict[str, Any]]] = {}
    for h in hits:
        key = tuple(_hashable(_get(h, f)) for f in d.group_by)
        grouped.setdefault(key, []).append(h)
    for key, items in grouped.items():
        group = {f: v for f, v in zip(d.group_by, key, strict=True) if v is not None}
        result.matches.append(
            Match(
                group=group,
                count=len(items),
                first_seen=_parse_ts(items[0]["@timestamp"]),
                last_seen=_parse_ts(items[-1]["@timestamp"]),
                event_ids=[_get(h, "event.id") for h in items[:MAX_EVIDENCE]],
                summary=f"{len(items)} matching event(s) ({_describe(group)})",
                synthetic=_is_synthetic(items),
            )
        )
    return result


def _best_window(
    hits: list[dict[str, Any]], window: timedelta, distinct: str | None, scope: Scope
) -> tuple[int, int, int]:
    """Sliding window over time-sorted hits: returns (best_value, start_idx, end_idx).

    The value is the number of events (or of distinct `distinct` values) in the window. Only
    windows that contain at least one new event are considered, so old activity that was
    already evaluated does not trigger again.
    """
    times = [_parse_ts(h["@timestamp"]) for h in hits]
    best, best_i, best_j = 0, 0, -1
    i = 0
    counts: dict[Any, int] = {}
    new_in_window = 0
    for j, h in enumerate(hits):
        if distinct:
            v = _hashable(_get(h, distinct))
            if v is not None:
                counts[v] = counts.get(v, 0) + 1
        new_in_window += _is_new(h, scope)
        while times[j] - times[i] > window:
            if distinct:
                v = _hashable(_get(hits[i], distinct))
                if v is not None:
                    counts[v] -= 1
                    if counts[v] == 0:
                        del counts[v]
            new_in_window -= _is_new(hits[i], scope)
            i += 1
        value = len(counts) if distinct else j - i + 1
        if new_in_window and value > best:
            best, best_i, best_j = value, i, j
    return best, best_i, best_j


def scan_threshold(d: ThresholdDefinition, scope: Scope) -> ScanResult:
    sel = selection_query(d.selection)
    new_q = _combine(*_base_filters(scope), _new_range(scope), sel)
    groups, total, truncated = _groups(scope, new_q, d.group_by)
    result = ScanResult(events_scanned=total, truncated=truncated)
    window = timedelta(minutes=d.window_minutes)
    extra = [scope.new_field] + ([d.distinct_field] if d.distinct_field else [])
    for g in groups:
        query = _combine(
            *_base_filters(scope),
            sel,
            *_group_filters(g["group"]),
            _time_range(g["first"] - window, g["last"] + window),
        )
        hits, _ = _fetch(scope, query, extra_fields=extra)
        best, i, j = _best_window(hits, window, d.distinct_field, scope)
        if best >= d.threshold:
            window_hits = hits[i : j + 1]
            what = f"{best} distinct {d.distinct_field}" if d.distinct_field else f"{best} events"
            result.matches.append(
                Match(
                    group=g["group"],
                    count=len(window_hits),
                    first_seen=_parse_ts(window_hits[0]["@timestamp"]),
                    last_seen=_parse_ts(window_hits[-1]["@timestamp"]),
                    event_ids=[_get(h, "event.id") for h in window_hits[:MAX_EVIDENCE]],
                    summary=f"{what} within {d.window_minutes} min ({_describe(g['group'])}); "
                    f"threshold {d.threshold}",
                    synthetic=_is_synthetic(window_hits),
                )
            )
    return result


def find_sequence(
    per_step: list[list[tuple[datetime, str]]], counts: list[int], window: timedelta
) -> list[tuple[datetime, str]] | None:
    """First ordered occurrence of the steps (each at least `counts[k]` times) in the window."""
    for start_ts, _ in per_step[0]:
        chosen: list[tuple[datetime, str]] = []
        used: set[str] = set()
        cursor = start_ts
        ok = True
        for k, events in enumerate(per_step):
            picked = [e for e in events if e[0] >= cursor and e[1] not in used][: counts[k]]
            if len(picked) < counts[k] or picked[-1][0] - start_ts > window:
                ok = False
                break
            chosen.extend(picked)
            used.update(e[1] for e in picked)
            cursor = picked[-1][0]
        if ok:
            return chosen
    return None


def scan_sequence(d: SequenceDefinition, scope: Scope) -> ScanResult:
    step_queries = [selection_query(s.selection) for s in d.steps]
    any_step = {"bool": {"should": step_queries, "minimum_should_match": 1}}
    new_q = _combine(*_base_filters(scope), _new_range(scope), any_step)
    groups, total, truncated = _groups(scope, new_q, d.group_by)
    result = ScanResult(events_scanned=total, truncated=truncated)
    window = timedelta(minutes=d.window_minutes)
    for g in groups:
        rng = _time_range(g["first"] - window, g["last"] + window)
        per_step: list[list[tuple[datetime, str]]] = []
        origins: dict[str, Any] = {}
        newest: dict[str, bool] = {}
        for q in step_queries:
            hits, _ = _fetch(
                scope,
                _combine(*_base_filters(scope), q, *_group_filters(g["group"]), rng),
                extra_fields=[scope.new_field],
            )
            per_step.append([(_parse_ts(h["@timestamp"]), _get(h, "event.id")) for h in hits])
            for h in hits:
                origins[_get(h, "event.id")] = _get(h, "event.dataset_origin")
                newest[_get(h, "event.id")] = _is_new(h, scope)
        chosen = find_sequence(per_step, [s.min_count for s in d.steps], window)
        if chosen and any(newest.get(eid) for _, eid in chosen):
            ids = [eid for _, eid in chosen]
            steps = " → ".join(
                f"{s.name} ×{s.min_count}" if s.min_count > 1 else s.name for s in d.steps
            )
            result.matches.append(
                Match(
                    group=g["group"],
                    count=len(chosen),
                    first_seen=min(t for t, _ in chosen),
                    last_seen=max(t for t, _ in chosen),
                    event_ids=ids[:MAX_EVIDENCE],
                    summary=f"Sequence {steps} within {d.window_minutes} min "
                    f"({_describe(g['group'])})",
                    synthetic=all(origins.get(i) == "synthetic" for i in ids),
                )
            )
    return result


def _count(scope: Scope, query: dict[str, Any]) -> int:
    return (
        get_es()
        .count(index=scope.index, ignore_unavailable=True, allow_no_indices=True, query=query)
        .body["count"]
    )


def scan_new_value(d: NewValueDefinition, scope: Scope) -> ScanResult:
    sel = selection_query(d.selection)
    new_q = _combine(*_base_filters(scope), _new_range(scope), sel)
    groups, total, truncated = _groups(scope, new_q, [d.entity_field, d.value_field])
    result = ScanResult(events_scanned=total, truncated=truncated)
    history = timedelta(days=d.history_days)
    for g in groups:
        entity, value = g["group"][d.entity_field], g["group"][d.value_field]
        before = {
            "range": {
                "@timestamp": {
                    "gte": (g["first"] - history).isoformat(),
                    "lt": g["first"].isoformat(),
                }
            }
        }
        entity_q = [
            *_base_filters(scope),
            sel,
            {"term": {_keyword(d.entity_field): entity}},
            before,
        ]
        seen = _count(scope, _combine(*entity_q, {"term": {_keyword(d.value_field): value}}))
        if seen:
            continue
        baseline = _count(scope, _combine(*entity_q))
        if baseline < d.min_history_events:
            continue
        query = _combine(*_base_filters(scope), _new_range(scope), sel, *_group_filters(g["group"]))
        hits, _ = _fetch(scope, query, size=MAX_EVIDENCE)
        result.matches.append(
            Match(
                group=g["group"],
                count=g["count"],
                first_seen=g["first"],
                last_seen=g["last"],
                event_ids=[_get(h, "event.id") for h in hits],
                summary=f"{d.entity_field}={entity} seen with new {d.value_field}={value} "
                f"(not seen in the previous {d.history_days} days; "
                f"{baseline} earlier events for this {d.entity_field})",
                synthetic=_is_synthetic(hits),
            )
        )
    return result


INDICATOR_GROUP_FIELD = "sentinel.indicator"
_TERMS_CHUNK = 10_000


def _normalize_event_value(family: str, value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if family == "ip":
        try:
            return ipaddress.ip_address(text).compressed
        except ValueError:
            return None
    if family == "domain":
        return text.lower().rstrip(".")
    if family == "hash":
        return text.lower()
    return text


def scan_indicator_match(d: IndicatorMatchDefinition, scope: Scope) -> ScanResult:
    from app.services.intel import MATCH_FIELDS  # avoid an import cycle

    index = scope.indicators or {}
    should: list[dict[str, Any]] = []
    for family, values in index.items():
        keys = sorted(values)
        for start in range(0, len(keys), _TERMS_CHUNK):
            chunk = keys[start : start + _TERMS_CHUNK]
            should += [{"terms": {f: chunk}} for f in MATCH_FIELDS[family]]
    if not should:
        return ScanResult()
    query = _combine(
        *_base_filters(scope), _new_range(scope),
        {"bool": {"should": should, "minimum_should_match": 1}},
    )  # fmt: skip
    fields = [f for family in index for f in MATCH_FIELDS[family]]
    hits, total = _fetch(scope, query, extra_fields=fields)
    result = ScanResult(events_scanned=total, truncated=total > len(hits))
    grouped: dict[str, tuple[Any, list[dict[str, Any]], set[str]]] = {}
    for h in hits:
        for family, values in index.items():
            for f in MATCH_FIELDS[family]:
                raw = _get(h, f)
                for item in raw if isinstance(raw, list) else [raw]:
                    v = _normalize_event_value(family, item)
                    if v is not None and v in values:
                        ref, items, where = grouped.setdefault(v, (values[v], [], set()))
                        if not items or items[-1] is not h:
                            items.append(h)
                        where.add(f)
    for value, (ref, items, where) in grouped.items():
        result.matches.append(
            Match(
                group={INDICATOR_GROUP_FIELD: value},
                count=len(items),
                first_seen=_parse_ts(items[0]["@timestamp"]),
                last_seen=_parse_ts(items[-1]["@timestamp"]),
                event_ids=[_get(h, "event.id") for h in items[:MAX_EVIDENCE]],
                summary=(
                    f"{len(items)} event(s) contain {ref.type} indicator {value} in "
                    f"{', '.join(sorted(where))} (confidence {ref.confidence}, {ref.status}, "
                    f"source: {', '.join(ref.sources)})"
                ),
                synthetic=_is_synthetic(items),
            )
        )
    return result


def load_indicators(db: Any, definition: Any, scope: Scope, now: datetime) -> None:
    """Attach the organization's active indicators to the scope of an indicator_match rule."""
    if not isinstance(definition, IndicatorMatchDefinition):
        return
    from app.services.intel import indicator_index  # avoid an import cycle

    scope.indicators = indicator_index(
        db,
        uuid.UUID(scope.organization_id),
        types=list(definition.indicator_types),
        min_confidence=definition.min_confidence,
        include_unverified=definition.include_unverified,
        now=now,
    )


def scan(definition: Any, scope: Scope) -> ScanResult:
    if isinstance(definition, MatchDefinition):
        return scan_match(definition, scope)
    if isinstance(definition, ThresholdDefinition):
        return scan_threshold(definition, scope)
    if isinstance(definition, SequenceDefinition):
        return scan_sequence(definition, scope)
    if isinstance(definition, NewValueDefinition):
        return scan_new_value(definition, scope)
    if isinstance(definition, IndicatorMatchDefinition):
        return scan_indicator_match(definition, scope)
    raise ValueError("unknown rule type")  # pragma: no cover


def group_matches_conditions(group: dict[str, Any], conditions: dict[str, str]) -> bool:
    """Used by suppressions: every condition must equal (or, for IPs, fall inside) the group."""
    for f, expected in conditions.items():
        actual = group.get(f)
        if actual is None:
            return False
        if f in IP_FIELDS:
            try:
                if ipaddress.ip_address(str(actual)) not in ipaddress.ip_network(
                    expected, strict=False
                ):
                    return False
            except ValueError:
                return False
        elif str(actual) != expected:
            return False
    return True
