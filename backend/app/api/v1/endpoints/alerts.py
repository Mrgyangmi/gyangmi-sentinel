import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import Alert, DetectionRule, SuppressionRule, User
from app.schemas.common import Page, PageParams
from app.schemas.detection import (
    AlertAssign,
    AlertComment,
    AlertDetail,
    AlertHistoryOut,
    AlertOut,
    AlertResolve,
    AlertStats,
    AlertSuppress,
    NotificationList,
    Severity,
    SuppressionCreate,
    SuppressionOut,
)
from app.services import alerts as alert_service
from app.services import events as event_service
from app.services import incidents as incident_service
from app.services.principal import Principal

router = APIRouter(prefix="/alerts", tags=["alerts"])
suppressions = APIRouter(prefix="/suppressions", tags=["alerts"])
notifications = APIRouter(prefix="/notifications", tags=["notifications"])

AlertStatus = Literal["new", "acknowledged", "resolved", "suppressed"]


def _detail(db: Session, alert: Alert, principal: Principal | None = None) -> AlertDetail:
    rule = db.get(DetectionRule, alert.rule_id)
    assignee = db.get(User, alert.assignee_id) if alert.assignee_id else None
    return AlertDetail(
        **AlertOut.model_validate(alert).model_dump(),
        rule_name=rule.name if rule else "",
        rule_description=rule.description if rule else "",
        rule_type=rule.rule_type if rule else "",
        assignee_name=assignee.full_name if assignee else None,
        history=[AlertHistoryOut.model_validate(h) for h in alert_service.history(db, alert)],
        incidents=[
            {"id": str(i.id), "ref": incident_service.ref(i), "title": i.title, "status": i.status}
            for i in incident_service.incidents_for_alert(db, principal, alert.id)
        ]
        if principal is not None and principal.has("incidents:read")
        else [],
    )


@router.get("", response_model=Page[AlertOut])
def list_alerts(
    status_: list[AlertStatus] | None = Query(default=None, alias="status"),
    severity: list[Severity] | None = Query(default=None),
    rule_id: uuid.UUID | None = None,
    assignee: str | None = Query(default=None, max_length=40),
    q: str | None = Query(default=None, max_length=200),
    synthetic: bool | None = None,
    paging: PageParams = Depends(),
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> Page[AlertOut]:
    items, total = alert_service.list_alerts(
        db,
        principal,
        status=list(status_ or []),
        severity=list(severity or []),
        rule_id=rule_id,
        assignee=assignee,
        q=q,
        synthetic=synthetic,
        offset=paging.offset,
        limit=paging.page_size,
    )
    return Page(
        items=[AlertOut.model_validate(a) for a in items],
        total=total,
        page=paging.page,
        page_size=paging.page_size,
    )


@router.get("/assignees")
def assignees(
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Active users who can triage alerts (for the assignment picker)."""
    users = alert_service.users_with_permission(db, principal.organization_id, "alerts:write")
    return [
        {"id": str(u.id), "full_name": u.full_name}
        for u in sorted(users, key=lambda u: u.full_name)
    ]


@router.get("/stats", response_model=AlertStats)
def stats(
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return alert_service.alert_stats(db, principal)


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(
    alert_id: uuid.UUID,
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    return _detail(db, alert_service.get_alert(db, principal, alert_id), principal)


@router.get("/{alert_id}/events")
def alert_events(
    alert_id: uuid.UUID,
    principal: Principal = Depends(require_permission("alerts:read", "events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The evidence events of an alert (up to 200), oldest first."""
    alert = alert_service.get_alert(db, principal, alert_id)
    return {"items": event_service.get_events_by_ids(db, principal, alert.evidence_event_ids)}


@router.post("/{alert_id}/acknowledge", response_model=AlertDetail)
def acknowledge(
    alert_id: uuid.UUID,
    body: AlertComment,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    return _detail(db, alert_service.acknowledge(db, principal, alert_id, body.comment), principal)


@router.post("/{alert_id}/resolve", response_model=AlertDetail)
def resolve(
    alert_id: uuid.UUID,
    body: AlertResolve,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    alert = alert_service.resolve(db, principal, alert_id, body.resolution, body.comment)
    return _detail(db, alert, principal)


@router.post("/{alert_id}/reopen", response_model=AlertDetail)
def reopen(
    alert_id: uuid.UUID,
    body: AlertComment,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    return _detail(db, alert_service.reopen(db, principal, alert_id, body.comment), principal)


@router.post("/{alert_id}/assign", response_model=AlertDetail)
def assign(
    alert_id: uuid.UUID,
    body: AlertAssign,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    return _detail(db, alert_service.assign(db, principal, alert_id, body.assignee_id), principal)


@router.post("/{alert_id}/comments", response_model=AlertDetail)
def add_comment(
    alert_id: uuid.UUID,
    body: AlertComment,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    return _detail(db, alert_service.comment(db, principal, alert_id, body.comment), principal)


@router.post("/{alert_id}/suppress", response_model=AlertDetail)
def suppress(
    alert_id: uuid.UUID,
    body: AlertSuppress,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AlertDetail:
    """Mark as known-benign and suppress future matches with the same group values."""
    return _detail(db, alert_service.suppress_alert(db, principal, alert_id, body), principal)


@suppressions.get("", response_model=list[SuppressionOut])
def list_suppressions(
    principal: Principal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[SuppressionRule]:
    return alert_service.list_suppressions(db, principal)


@suppressions.post("", response_model=SuppressionOut, status_code=status.HTTP_201_CREATED)
def create_suppression(
    body: SuppressionCreate,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> SuppressionRule:
    return alert_service.create_suppression(db, principal, body)


@suppressions.delete("/{suppression_id}", response_model=SuppressionOut)
def deactivate_suppression(
    suppression_id: uuid.UUID,
    principal: Principal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> SuppressionRule:
    return alert_service.deactivate_suppression(db, principal, suppression_id)


@notifications.get("", response_model=NotificationList)
def my_notifications(
    principal: Principal = Depends(require_permission()),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return alert_service.list_notifications(db, principal)


@notifications.post("/read-all", status_code=status.HTTP_204_NO_CONTENT)
def read_all(
    principal: Principal = Depends(require_permission()),
    db: Session = Depends(get_db),
) -> None:
    alert_service.mark_read(db, principal, None)


@notifications.post("/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def read_one(
    notification_id: uuid.UUID,
    principal: Principal = Depends(require_permission()),
    db: Session = Depends(get_db),
) -> None:
    alert_service.mark_read(db, principal, notification_id)
