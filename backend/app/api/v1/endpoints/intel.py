import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.schemas.common import Page, PageParams
from app.schemas.intel import (
    FeedCreate,
    FeedOut,
    FeedUpdate,
    ImportResult,
    IndicatorCreate,
    IndicatorImport,
    IndicatorOut,
    IndicatorReview,
    IndicatorStatus,
    IndicatorType,
    IndicatorUpdate,
    IntelStats,
    LookupResult,
    RefreshResult,
)
from app.services import intel as svc
from app.services.principal import Principal

router = APIRouter(prefix="/intel", tags=["threat-intel"])

READ = "intel:read"
WRITE = "intel:write"


@router.get("/indicators", response_model=Page[IndicatorOut])
def list_indicators(
    type_: IndicatorType | None = Query(default=None, alias="type"),
    status_: IndicatorStatus | None = Query(default=None, alias="status"),
    state: Literal["active", "expired", "hit"] | None = None,
    q: str | None = Query(default=None, max_length=300),
    feed_id: uuid.UUID | None = None,
    paging: PageParams = Depends(),
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items, total = svc.list_indicators(
        db, principal, type_=type_, status=status_, state=state, q=q, feed_id=feed_id,
        offset=paging.offset, limit=paging.page_size,
    )  # fmt: skip
    return {"items": items, "total": total, "page": paging.page, "page_size": paging.page_size}


@router.post("/indicators", response_model=IndicatorOut, status_code=status.HTTP_201_CREATED)
def create_indicator(
    body: IndicatorCreate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.create_indicator(db, principal, body)


@router.post("/indicators/import", response_model=ImportResult)
def import_indicators(
    body: IndicatorImport,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Import a pasted list (one value per line, or CSV with a 'value' column). Imported
    indicators start as unverified; an analyst confirms them after review."""
    return svc.import_indicators(db, principal, body)


@router.get("/indicators/{indicator_id}", response_model=IndicatorOut)
def get_indicator(
    indicator_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.get_indicator(db, principal, indicator_id)


@router.patch("/indicators/{indicator_id}", response_model=IndicatorOut)
def update_indicator(
    indicator_id: uuid.UUID,
    body: IndicatorUpdate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.update_indicator(db, principal, indicator_id, body)


@router.post("/indicators/{indicator_id}/review", response_model=IndicatorOut)
def review_indicator(
    indicator_id: uuid.UUID,
    body: IndicatorReview,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.review_indicator(db, principal, indicator_id, body.status, body.note)


@router.delete("/indicators/{indicator_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_indicator(
    indicator_id: uuid.UUID,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.delete_indicator(db, principal, indicator_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/lookup", response_model=LookupResult)
def lookup(
    value: str = Query(min_length=1, max_length=2048),
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    found = svc.classify(value)
    return {
        "value": value,
        "recognized_type": found[0] if found else None,
        "normalized": found[1] if found else None,
        "indicators": svc.lookup(db, principal, value),
    }


@router.get("/stats", response_model=IntelStats)
def intel_stats(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return svc.stats(db, principal)


def _feed_out(feed: Any, count: int) -> dict[str, Any]:
    data = {k: getattr(feed, k) for k in FeedOut.model_fields if hasattr(feed, k)}
    data["indicator_count"] = count
    return data


@router.get("/feeds", response_model=list[FeedOut])
def list_feeds(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    return [_feed_out(f, c) for f, c in svc.list_feeds(db, principal)]


@router.post("/feeds", response_model=FeedOut, status_code=status.HTTP_201_CREATED)
def create_feed(
    body: FeedCreate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Register a feed you are licensed to use. It must be https and publicly reachable.
    The worker downloads it on its interval; feed indicators start as unverified."""
    return _feed_out(svc.create_feed(db, principal, body), 0)


@router.patch("/feeds/{feed_id}", response_model=FeedOut)
def update_feed(
    feed_id: uuid.UUID,
    body: FeedUpdate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    feed = svc.update_feed(db, principal, feed_id, body)
    counts = dict((f.id, c) for f, c in svc.list_feeds(db, principal))
    return _feed_out(feed, counts.get(feed.id, 0))


@router.delete("/feeds/{feed_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_feed(
    feed_id: uuid.UUID,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.delete_feed(db, principal, feed_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/feeds/{feed_id}/refresh", response_model=RefreshResult)
def refresh_feed(
    feed_id: uuid.UUID,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Download the feed now (also done by the worker on the feed's interval)."""
    feed = svc.get_feed(db, principal, feed_id)
    result = svc.refresh_feed(db, feed)
    svc._audit(db, principal, "intel.feed.refresh", "threat_feed", feed.id, ok=result["ok"])
    db.commit()
    return result
