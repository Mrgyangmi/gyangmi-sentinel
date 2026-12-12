import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import AuditLog
from app.schemas.common import Page, PageParams
from app.schemas.users import AuditLogOut
from app.services.principal import Principal

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=Page[AuditLogOut])
def list_audit_logs(
    params: PageParams = Depends(),
    action: str | None = Query(default=None, max_length=64),
    actor_user_id: uuid.UUID | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    principal: Principal = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> Page[AuditLogOut]:
    stmt = select(AuditLog).where(AuditLog.organization_id == principal.organization_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_user_id:
        stmt = stmt.where(AuditLog.actor_user_id == actor_user_id)
    if since:
        stmt = stmt.where(AuditLog.created_at >= since)
    if until:
        stmt = stmt.where(AuditLog.created_at < until)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).all()
    return Page(
        items=[AuditLogOut.model_validate(r) for r in rows], total=total,
        page=params.page, page_size=params.page_size,
    )  # fmt: skip
