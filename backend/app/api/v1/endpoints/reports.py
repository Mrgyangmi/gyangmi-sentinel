import uuid
from typing import Any

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.schemas.common import Page, PageParams
from app.schemas.reports import ReportCreate, ReportOut, ScheduleCreate, ScheduleOut, ScheduleUpdate
from app.services import reports as svc
from app.services.principal import Principal

router = APIRouter(prefix="/reports", tags=["reports"])

READ = "reports:read"
WRITE = "reports:write"
MEDIA = {"pdf": "application/pdf", "csv": "text/csv; charset=utf-8"}


@router.get("/types")
def report_types(principal: Principal = Depends(require_permission(READ))) -> list[dict[str, Any]]:
    """Report types, and whether you hold the permissions each one needs."""
    return svc.catalogue(principal)


@router.get("", response_model=Page[ReportOut])
def list_reports(
    paging: PageParams = Depends(),
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Reports of the types you may read."""
    items, total = svc.list_reports(db, principal, paging.offset, paging.page_size)
    return {"items": items, "total": total, "page": paging.page, "page_size": paging.page_size}


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(
    body: ReportCreate,
    principal: Principal = Depends(require_permission(READ, WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    """Generate a report now (default period: the last 7 days). A report that fails is stored
    with its error."""
    return svc.create_report(
        db, principal, body.report_type, body.format, body.period_start, body.period_end
    )


@router.get("/schedules", response_model=list[ScheduleOut])
def list_schedules(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> Any:
    return svc.list_schedules(db, principal)


@router.post("/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED)
def create_schedule(
    body: ScheduleCreate,
    principal: Principal = Depends(require_permission(READ, WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    """Daily reports run at 00:00 UTC, weekly on Mondays, monthly on the 1st, each covering
    the period that just ended."""
    return svc.create_schedule(db, principal, body)


@router.patch("/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(
    schedule_id: uuid.UUID,
    body: ScheduleUpdate,
    principal: Principal = Depends(require_permission(READ, WRITE)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.update_schedule(db, principal, schedule_id, body)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ, WRITE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.delete_schedule(db, principal, schedule_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{report_id}", response_model=ReportOut)
def get_report(
    report_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> Any:
    return svc.get_report(db, principal, report_id)


@router.get("/{report_id}/download")
def download(
    report_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> Response:
    report = svc.download(db, principal, report_id)
    stamp = report.created_at.strftime("%Y%m%d-%H%M")
    name = f"sentinel-{report.report_type}-{stamp}.{report.format}"
    return Response(
        content=report.content,
        media_type=MEDIA[report.format],
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "X-Report-SHA256": report.sha256,
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(
    report_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ, WRITE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.delete_report(db, principal, report_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
