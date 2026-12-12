import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import LogSource, Organization
from app.schemas.common import Page, PageParams
from app.schemas.events import (
    BatchOut,
    FailureOut,
    IntegrityReport,
    LogSourceCreate,
    LogSourceOut,
    LogSourceUpdate,
    LogSourceWithKey,
    RetentionResult,
)
from app.services import logs as log_service
from app.services.principal import Principal

router = APIRouter(prefix="/logs", tags=["logs"])


def _with_key(source: LogSource, key: str) -> LogSourceWithKey:
    return LogSourceWithKey(**LogSourceOut.model_validate(source).model_dump(), api_key=key)


@router.get("/sources", response_model=list[LogSourceOut])
def list_sources(
    principal: Principal = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> list[LogSource]:
    return log_service.list_sources(db, principal)


@router.post("/sources", response_model=LogSourceWithKey, status_code=status.HTTP_201_CREATED)
def create_source(
    body: LogSourceCreate,
    principal: Principal = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
) -> LogSourceWithKey:
    """Register a log source. The returned `api_key` is shown only once."""
    source, key = log_service.create_source(db, principal, body)
    return _with_key(source, key)


@router.patch("/sources/{source_id}", response_model=LogSourceOut)
def update_source(
    source_id: uuid.UUID,
    body: LogSourceUpdate,
    principal: Principal = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
) -> LogSource:
    return log_service.update_source(db, principal, source_id, body)


@router.post("/sources/{source_id}/rotate-key", response_model=LogSourceWithKey)
def rotate_key(
    source_id: uuid.UUID,
    principal: Principal = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
) -> LogSourceWithKey:
    """Issue a new key. The old key stops working immediately."""
    source, key = log_service.rotate_key(db, principal, source_id)
    return _with_key(source, key)


@router.get("/sources/{source_id}/integrity", response_model=IntegrityReport)
def verify_integrity(
    source_id: uuid.UUID,
    principal: Principal = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> IntegrityReport:
    return log_service.verify_integrity(db, principal, source_id)


@router.post("/sources/{source_id}/retention", response_model=RetentionResult)
def apply_retention(
    source_id: uuid.UUID,
    principal: Principal = Depends(require_permission("sources:write")),
    db: Session = Depends(get_db),
) -> RetentionResult:
    """Delete this source's events older than its retention period now."""
    source = log_service.get_source(db, principal, source_id)
    org = db.get(Organization, principal.organization_id)
    deleted, cutoff = log_service.apply_retention(db, org, source)  # type: ignore[arg-type]
    return RetentionResult(source_id=source.id, deleted=deleted, cutoff=cutoff)


@router.get("/batches", response_model=Page[BatchOut])
def list_batches(
    params: PageParams = Depends(),
    source_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> Page[BatchOut]:
    rows, total = log_service.list_batches(db, principal, params, source_id)
    return Page(items=[BatchOut.model_validate(r) for r in rows], total=total,
                page=params.page, page_size=params.page_size)  # fmt: skip


@router.get("/failures", response_model=Page[FailureOut])
def list_failures(
    params: PageParams = Depends(),
    source_id: uuid.UUID | None = None,
    reason: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_permission("sources:read")),
    db: Session = Depends(get_db),
) -> Page[FailureOut]:
    rows, total = log_service.list_failures(db, principal, params, source_id, reason)
    return Page(items=[FailureOut.model_validate(r) for r in rows], total=total,
                page=params.page, page_size=params.page_size)  # fmt: skip
