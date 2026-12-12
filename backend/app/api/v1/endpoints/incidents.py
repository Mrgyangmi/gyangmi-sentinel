import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Path, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.errors import forbidden
from app.db.session import get_db
from app.models import Incident, User
from app.schemas.attack import IncidentTechniqueCreate
from app.schemas.common import Page, PageParams
from app.schemas.incidents import (
    AlertEvidenceCreate,
    AlertLink,
    AlertUnlink,
    CustodyOut,
    EventEvidenceCreate,
    EvidenceOut,
    FileEvidenceCreate,
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentStatus,
    IncidentUpdate,
    LinkedAlertOut,
    LinkResult,
    NoteCreate,
    NoteOut,
    Severity,
    StatusChange,
    TimelineItem,
    VerifyOut,
    as_dict,
)
from app.services import alerts as alert_service
from app.services import attack
from app.services import incidents as svc
from app.services.principal import Principal

router = APIRouter(prefix="/incidents", tags=["incidents"])

READ = "incidents:read"
WRITE = "incidents:write"


def _names(db: Session, org_id: uuid.UUID) -> dict[uuid.UUID, str]:
    rows = db.execute(select(User.id, User.full_name).where(User.organization_id == org_id))
    return dict(rows.all())


def _out(incident: Incident, names: dict[uuid.UUID, str], count: int) -> dict[str, Any]:
    return as_dict(
        incident, IncidentOut, ref=svc.ref(incident), alert_count=count,
        assignee_name=names.get(incident.assignee_id) if incident.assignee_id else None,
    )  # fmt: skip


def _detail(db: Session, incident: Incident) -> dict[str, Any]:
    names = _names(db, incident.organization_id)
    alerts = svc.linked_alerts(db, incident)
    evidence = svc.evidence_list(db, incident)
    custody: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for c in svc.custody(db, [e.id for e in evidence]):
        custody.setdefault(c.evidence_id, []).append(
            as_dict(c, CustodyOut, actor_name=names.get(c.actor_user_id))
        )
    return {
        **_out(incident, names, len(alerts)),
        "alerts": [as_dict(a, LinkedAlertOut) for a in alerts],
        "notes": [
            as_dict(n, NoteOut, author_name=names.get(n.author_id)) for n in svc.notes(db, incident)
        ],  # fmt: skip
        "evidence": [
            as_dict(
                e,
                EvidenceOut,
                collected_by_name=names.get(e.collected_by),
                custody=custody.get(e.id, []),
            )
            for e in evidence
        ],  # fmt: skip
        "techniques": attack.incident_techniques(db, incident.id),
        "allowed_transitions": list(svc.TRANSITIONS[incident.status]),
    }


@router.get("", response_model=Page[IncidentOut])
def list_incidents(
    status_: list[IncidentStatus] | None = Query(default=None, alias="status"),
    severity: list[Severity] | None = Query(default=None),
    assignee: Literal["me", "none"] | None = None,
    q: str | None = Query(default=None, max_length=200),
    paging: PageParams = Depends(),
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items, total = svc.list_incidents(
        db, principal, status=list(status_ or []), severity=list(severity or []),
        assignee=assignee, q=q, offset=paging.offset, limit=paging.page_size,
    )  # fmt: skip
    counts = svc.alert_counts(db, [i.id for i in items])
    names = _names(db, principal.organization_id)
    return {"items": [_out(i, names, counts.get(i.id, 0)) for i in items], "total": total,
            "page": paging.page, "page_size": paging.page_size}  # fmt: skip


@router.get("/stats")
def incident_stats(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return svc.stats(db, principal.organization_id)


@router.get("/assignees")
def assignees(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    """Active users who can manage incidents (for the assignment picker)."""
    users = alert_service.users_with_permission(db, principal.organization_id, WRITE)
    return [{"id": str(u.id), "full_name": u.full_name}
            for u in sorted(users, key=lambda u: u.full_name)]  # fmt: skip


@router.post("", response_model=IncidentDetail, status_code=status.HTTP_201_CREATED)
def create_incident(
    body: IncidentCreate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.alert_ids and not principal.has("alerts:read"):
        raise forbidden("Missing permission: alerts:read")
    return _detail(db, svc.create_incident(db, principal, body))


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(
    incident_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _detail(db, svc.get_incident(db, principal, incident_id))


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(
    incident_id: uuid.UUID,
    body: IncidentUpdate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _detail(db, svc.update_incident(db, principal, incident_id, body))


@router.post("/{incident_id}/status", response_model=IncidentDetail)
def change_status(
    incident_id: uuid.UUID,
    body: StatusChange,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _detail(db, svc.change_status(db, principal, incident_id, body.status, body.summary))


@router.post("/{incident_id}/alerts", response_model=LinkResult)
def link_alerts(
    incident_id: uuid.UUID,
    body: AlertLink,
    principal: Principal = Depends(require_permission(WRITE, "alerts:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return {"added": svc.link_alerts(db, principal, incident_id, body.alert_ids)}


@router.delete("/{incident_id}/alerts/{alert_id}", status_code=status.HTTP_204_NO_CONTENT)
def unlink_alert(
    incident_id: uuid.UUID,
    alert_id: uuid.UUID,
    body: AlertUnlink,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.unlink_alert(db, principal, incident_id, alert_id, body.reason)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=status.HTTP_201_CREATED)
def add_note(
    incident_id: uuid.UUID,
    body: NoteCreate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    note = svc.add_note(db, principal, incident_id, body.body)
    return as_dict(note, NoteOut, author_name=db.get(User, principal.user_id).full_name)


@router.post("/{incident_id}/attack", response_model=IncidentDetail)
def add_technique(
    incident_id: uuid.UUID,
    body: IncidentTechniqueCreate,
    principal: Principal = Depends(require_permission(WRITE, "mitre:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record that the investigation found (or suspects) this ATT&CK technique."""
    svc.add_technique(db, principal, incident_id, body.technique_id, body.confidence, body.note)
    return _detail(db, svc.get_incident(db, principal, incident_id))


@router.delete("/{incident_id}/attack/{technique_id}", response_model=IncidentDetail)
def remove_technique(
    incident_id: uuid.UUID,
    technique_id: str = Path(pattern=r"^[Tt]\d{4}(\.\d{3})?$"),
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    svc.remove_technique(db, principal, incident_id, technique_id)
    return _detail(db, svc.get_incident(db, principal, incident_id))


def _evidence_out(db: Session, evidence: Any) -> dict[str, Any]:
    names = _names(db, evidence.organization_id)
    custody = [as_dict(c, CustodyOut, actor_name=names.get(c.actor_user_id))
               for c in svc.custody(db, [evidence.id])]  # fmt: skip
    return as_dict(evidence, EvidenceOut, collected_by_name=names.get(evidence.collected_by),
                   custody=custody)  # fmt: skip


@router.post(
    "/{incident_id}/evidence/file", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED
)
def add_file_evidence(
    incident_id: uuid.UUID,
    body: FileEvidenceCreate,
    principal: Principal = Depends(require_permission(WRITE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Attach a file (base64). The server hashes it with SHA-256 and starts its custody log."""
    return _evidence_out(db, svc.add_file_evidence(db, principal, incident_id, body))


@router.post(
    "/{incident_id}/evidence/event", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED
)
def add_event_evidence(
    incident_id: uuid.UUID,
    body: EventEvidenceCreate,
    principal: Principal = Depends(require_permission(WRITE, "events:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Snapshot an event from the event store into the incident (hashed JSON)."""
    ev = svc.add_event_evidence(db, principal, incident_id, body.event_id, body.description)
    return _evidence_out(db, ev)


@router.post(
    "/{incident_id}/evidence/alert", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED
)
def add_alert_evidence(
    incident_id: uuid.UUID,
    body: AlertEvidenceCreate,
    principal: Principal = Depends(require_permission(WRITE, "alerts:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ev = svc.add_alert_evidence(db, principal, incident_id, body.alert_id, body.description)
    return _evidence_out(db, ev)


@router.post("/{incident_id}/evidence/{evidence_id}/verify", response_model=VerifyOut)
def verify_evidence(
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Recompute the SHA-256 of stored evidence and record the check in the custody log."""
    return svc.verify_evidence(db, principal, incident_id, evidence_id)


@router.get("/{incident_id}/evidence/{evidence_id}/download")
def download_evidence(
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> Response:
    evidence, content, ok = svc.download_evidence(db, principal, incident_id, evidence_id)
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in evidence.name)[:120]
    return Response(
        content=content,
        # Always served as a download, never rendered by the browser.
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe or "evidence"}"',
            "X-Evidence-SHA256": evidence.sha256,
            "X-Evidence-Hash-Matches": "true" if ok else "false",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{incident_id}/timeline", response_model=list[TimelineItem])
def timeline(
    incident_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return svc.timeline(db, svc.get_incident(db, principal, incident_id))


@router.get("/{incident_id}/report.md")
def report(
    incident_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> Response:
    text = svc.report_markdown(db, principal, incident_id)
    incident = svc.get_incident(db, principal, incident_id)
    return Response(
        content=text,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{svc.ref(incident)}.md"'},
    )
