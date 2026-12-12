import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.config import get_settings
from app.core.errors import AppError, bad_request
from app.core.rate_limit import limiter
from app.db.session import get_db
from app.schemas.common import ErrorResponse
from app.schemas.events import (
    EventPage,
    EventStats,
    IngestFailureOut,
    IngestRequest,
    IngestResponse,
)
from app.services import events as event_service
from app.services import logs as log_service
from app.services.events import EventFilters
from app.services.ingest.common import valid_ip
from app.services.ingest.pipeline import ingest
from app.services.principal import Principal

router = APIRouter(prefix="/events", tags=["events"])

INGEST_REQUESTS_PER_MINUTE = 600


async def _read_events(request: Request) -> list[dict[str, Any]]:
    settings = get_settings()
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > settings.ingest_max_body_bytes:
        raise AppError(413, "payload_too_large", "Request body is too large")
    body = await request.body()
    if len(body) > settings.ingest_max_body_bytes:
        raise AppError(413, "payload_too_large", "Request body is too large")
    if not body.strip():
        raise bad_request("Request body is empty", "empty_body")
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    try:
        if content_type in ("application/x-ndjson", "application/jsonl", "application/json-lines"):
            events = [json.loads(line) for line in body.splitlines() if line.strip()]
        else:
            parsed = json.loads(body)
            if isinstance(parsed, list):
                events = parsed
            else:
                events = IngestRequest.model_validate(parsed).events
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise bad_request("Body is not valid JSON / NDJSON", "invalid_json") from exc
    except ValueError as exc:
        raise bad_request(
            'Expected {"events": [...]}, a JSON array or NDJSON', "invalid_body"
        ) from exc
    if not events:
        raise bad_request("No events in request", "empty_body")
    if not all(isinstance(e, dict) for e in events):
        raise bad_request("Every event must be a JSON object", "invalid_body")
    return events


@router.post(
    "/ingest",
    response_model=IngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={401: {"model": ErrorResponse}, 413: {"model": ErrorResponse},
               503: {"model": ErrorResponse}},
)  # fmt: skip
async def ingest_events(
    request: Request,
    x_sentinel_source_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Submit a batch of raw events for one log source.

    Authenticate with the source key in the `X-Sentinel-Source-Key` header. The body may be
    `{"events": [...]}`, a JSON array, or NDJSON (`Content-Type: application/x-ndjson`).
    Retrying a batch is safe: identical events are detected and counted as duplicates.
    """
    source = log_service.authenticate_source(db, x_sentinel_source_key)
    retry_after = limiter.hit(f"ingest:{source.id}", INGEST_REQUESTS_PER_MINUTE, 60)
    if retry_after is not None:
        raise AppError(429, "rate_limited", "Too many ingest requests",
                       {"Retry-After": str(retry_after)})  # fmt: skip
    events = await _read_events(request)
    result = ingest(db, source, events)
    return IngestResponse(
        batch_id=result.batch_id,
        status=result.status,
        received=result.received,
        accepted=result.accepted,
        duplicates=result.duplicates,
        failed=len(result.failures),
        failures=[
            IngestFailureOut(position=f.position, reason=f.reason, detail=f.detail)
            for f in result.failures[:100]
        ],
    )


def _filters(
    q: str | None = Query(default=None, max_length=500),
    start: datetime | None = None,
    end: datetime | None = None,
    dataset: str | None = Query(default=None, max_length=64),
    category: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, pattern="^(success|failure|unknown)$"),
    action: str | None = Query(default=None, max_length=64),
    host: str | None = Query(default=None, max_length=255),
    user: str | None = Query(default=None, max_length=255),
    source_ip: str | None = Query(default=None, max_length=64),
    source_id: str | None = Query(default=None, max_length=64),
    origin: str | None = Query(default=None, pattern="^(real|synthetic)$"),
) -> EventFilters:
    if source_ip and valid_ip(source_ip) is None:
        raise bad_request("source_ip must be an IP address", "invalid_ip")
    return EventFilters(q=q, start=start, end=end, dataset=dataset, category=category,
                        outcome=outcome, action=action, host=host, user=user,
                        source_ip=source_ip, source_id=source_id, origin=origin)  # fmt: skip


@router.get("", response_model=EventPage)
def search_events(
    filters: EventFilters = Depends(_filters),
    size: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=500),
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> EventPage:
    """Search normalized events, newest first. Use `next_cursor` for the next page."""
    items, total, exact, next_cursor = event_service.search_events(
        db, principal, filters, size, cursor
    )
    return EventPage(items=items, total=total, total_is_exact=exact, next_cursor=next_cursor)


@router.get("/stats", response_model=EventStats)
def event_stats(
    filters: EventFilters = Depends(_filters),
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Counts over time and top values. Defaults to the last 24 hours."""
    return event_service.event_stats(db, principal, filters)


@router.get("/{event_id}")
def get_event(
    event_id: str,
    principal: Principal = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not (len(event_id) == 64 and all(c in "0123456789abcdef" for c in event_id)):
        raise bad_request("Invalid event id", "invalid_event_id")
    return event_service.get_event(db, principal, event_id)
