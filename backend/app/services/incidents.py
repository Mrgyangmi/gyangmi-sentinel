"""Incident management: create from alerts, classify, assign, track status, keep notes and
hashed evidence with a chain of custody, and build a timeline and a closure report."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import bad_request, conflict, not_found
from app.models import (
    Alert,
    DetectionRule,
    EvidenceCustody,
    Incident,
    IncidentAlert,
    IncidentEvidence,
    IncidentHistory,
    IncidentNote,
    IncidentTechnique,
    Organization,
    User,
)
from app.services import attack, audit
from app.services import events as event_service
from app.services.alerts import users_with_permission
from app.services.principal import Principal

OPEN_STATUSES = ("open", "investigating", "contained")
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Allowed moves. Resolved and closed incidents can be reopened (back to investigating).
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "open": ("investigating", "contained", "resolved"),
    "investigating": ("contained", "resolved"),
    "contained": ("investigating", "resolved"),
    "resolved": ("closed", "investigating"),
    "closed": ("investigating",),
}


def ref(incident: Incident) -> str:
    return f"INC-{incident.number:04d}"


def _history(
    db: Session,
    incident: Incident,
    kind: str,
    summary: str,
    actor: uuid.UUID | None,
    **details: Any,
) -> None:
    db.add(
        IncidentHistory(
            incident_id=incident.id,
            actor_user_id=actor,
            kind=kind,
            summary=summary[:500],
            details=details,
        )
    )


def _audit(db: Session, p: Principal, action: str, incident: Incident, **details: Any) -> None:
    audit.record(
        db, organization_id=p.organization_id, actor_user_id=p.user_id, action=action,
        target_type="incident", target_id=incident.id,
        details={"ref": ref(incident), **details}, ip_address=p.ip_address,
    )  # fmt: skip


def get_incident(
    db: Session, principal: Principal, incident_id: uuid.UUID, lock: bool = False
) -> Incident:
    stmt = select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == principal.organization_id
    )
    if lock:
        stmt = stmt.with_for_update()
    incident = db.scalar(stmt)
    if incident is None:
        raise not_found("Incident not found")
    return incident


def _org_alerts(db: Session, principal: Principal, alert_ids: list[uuid.UUID]) -> list[Alert]:
    if not alert_ids:
        return []
    alerts = db.scalars(
        select(Alert).where(
            Alert.id.in_(alert_ids), Alert.organization_id == principal.organization_id
        )
    ).all()
    if len(alerts) != len(set(alert_ids)):
        raise not_found("One or more alerts were not found")
    return list(alerts)


def _check_assignee(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    allowed = users_with_permission(db, principal.organization_id, "incidents:write")
    user = next((u for u in allowed if u.id == user_id), None)
    if user is None:
        raise bad_request("The assignee must be an active user who can manage incidents")
    return user


def create_incident(db: Session, principal: Principal, data: Any) -> Incident:
    alerts = _org_alerts(db, principal, data.alert_ids)
    # Serialize numbering per organization.
    db.execute(
        select(Organization.id)
        .where(Organization.id == principal.organization_id)
        .with_for_update()
    )
    number = (
        db.scalar(
            select(func.max(Incident.number)).where(
                Incident.organization_id == principal.organization_id
            )
        )
        or 0
    ) + 1
    severity = data.severity
    if severity is None:
        severity = max((a.severity for a in alerts), key=SEVERITY_ORDER.get, default="medium")
    if data.assignee_id:
        _check_assignee(db, principal, data.assignee_id)
    now = datetime.now(UTC)
    incident = Incident(
        organization_id=principal.organization_id,
        number=number,
        title=data.title,
        description=data.description,
        classification=data.classification,
        severity=severity,
        status="open",
        assignee_id=data.assignee_id,
        created_by=principal.user_id,
        opened_at=now,
    )
    db.add(incident)
    db.flush()
    _history(db, incident, "created", f"Incident {ref(incident)} opened", principal.user_id,
             severity=severity, classification=data.classification)  # fmt: skip
    for alert in alerts:
        _link(db, principal, incident, alert)
    _audit(db, principal, "incident.create", incident, alerts=len(alerts))
    db.commit()
    return incident


def _link(db: Session, principal: Principal, incident: Incident, alert: Alert) -> bool:
    exists = db.get(IncidentAlert, (incident.id, alert.id))
    if exists:
        return False
    db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id, linked_by=principal.user_id))
    _history(db, incident, "alert_linked", f"Alert linked: {alert.title}", principal.user_id,
             alert_id=str(alert.id))  # fmt: skip
    return True


def link_alerts(
    db: Session, principal: Principal, incident_id: uuid.UUID, alert_ids: list[uuid.UUID]
) -> int:
    incident = get_incident(db, principal, incident_id, lock=True)
    added = sum(_link(db, principal, incident, a) for a in _org_alerts(db, principal, alert_ids))
    if added:
        _audit(db, principal, "incident.link_alerts", incident, added=added)
    db.commit()
    return added


def unlink_alert(
    db: Session, principal: Principal, incident_id: uuid.UUID, alert_id: uuid.UUID, reason: str
) -> None:
    incident = get_incident(db, principal, incident_id, lock=True)
    link = db.get(IncidentAlert, (incident.id, alert_id))
    if link is None:
        raise not_found("The alert is not linked to this incident")
    alert = db.get(Alert, alert_id)
    db.delete(link)
    title = alert.title if alert else str(alert_id)
    _history(db, incident, "alert_unlinked", f"Alert unlinked: {title}", principal.user_id,
             alert_id=str(alert_id), reason=reason)  # fmt: skip
    _audit(db, principal, "incident.unlink_alert", incident, alert_id=str(alert_id), reason=reason)
    db.commit()


def update_incident(
    db: Session, principal: Principal, incident_id: uuid.UUID, data: Any
) -> Incident:
    incident = get_incident(db, principal, incident_id, lock=True)
    changes = data.model_dump(exclude_unset=True)
    if "assignee_id" in changes and changes["assignee_id"] is not None:
        _check_assignee(db, principal, changes["assignee_id"])
    labels = {"title": "Title", "description": "Description", "classification": "Classification",
              "severity": "Severity", "assignee_id": "Assignee"}  # fmt: skip
    recorded: dict[str, Any] = {}
    for key, value in changes.items():
        old = getattr(incident, key)
        if old == value:
            continue
        setattr(incident, key, value)
        recorded[key] = str(value) if value is not None else None
        if key == "assignee_id":
            user = db.get(User, value) if value else None
            summary = f"Assigned to {user.full_name}" if user else "Unassigned"
            _history(
                db, incident, "assigned", summary, principal.user_id, assignee_id=recorded[key]
            )
        elif key == "description":
            _history(db, incident, "updated", "Description updated", principal.user_id)
        else:
            _history(db, incident, "updated", f"{labels[key]}: {old} → {value}", principal.user_id,
                     field=key, old=str(old), new=str(value))  # fmt: skip
    if recorded:
        _audit(db, principal, "incident.update", incident, **recorded)
    db.commit()
    return incident


def change_status(
    db: Session, principal: Principal, incident_id: uuid.UUID, status: str, summary: str
) -> Incident:
    incident = get_incident(db, principal, incident_id, lock=True)
    if status == incident.status:
        raise conflict(f"The incident is already {status}")
    if status not in TRANSITIONS[incident.status]:
        raise conflict(f"An incident cannot move from {incident.status} to {status}")
    needs_summary = status == "resolved" or (status == "closed" and not incident.resolution_summary)
    if needs_summary and len(summary.strip()) < 10:
        raise bad_request(
            "Write a resolution summary (at least 10 characters): what happened, what was "
            "done, and why it is resolved",
            "summary_required",
        )
    now = datetime.now(UTC)
    old = incident.status
    incident.status = status
    if status == "contained" and incident.contained_at is None:
        incident.contained_at = now
    if status == "resolved":
        incident.resolved_at = now
        incident.resolution_summary = summary.strip()
    if status == "closed":
        incident.closed_at = now
        if summary.strip():
            incident.resolution_summary = summary.strip()
    if status == "investigating" and old in ("resolved", "closed"):
        incident.resolved_at = incident.closed_at = None
    text = f"Status: {old} → {status}" + (f". {summary.strip()}" if summary.strip() else "")
    _history(db, incident, "status", text, principal.user_id, from_status=old, to_status=status)
    _audit(db, principal, "incident.status", incident, from_status=old, to_status=status)
    db.commit()
    return incident


def list_incidents(
    db: Session,
    principal: Principal,
    *,
    status: list[str],
    severity: list[str],
    assignee: str | None,
    q: str | None,
    offset: int,
    limit: int,
) -> tuple[list[Incident], int]:
    stmt: Select = select(Incident).where(Incident.organization_id == principal.organization_id)
    if status:
        stmt = stmt.where(Incident.status.in_(status))
    if severity:
        stmt = stmt.where(Incident.severity.in_(severity))
    if assignee == "me":
        stmt = stmt.where(Incident.assignee_id == principal.user_id)
    elif assignee == "none":
        stmt = stmt.where(Incident.assignee_id.is_(None))
    if q:
        term = q.strip()
        if term.upper().startswith("INC-") and term[4:].isdigit():
            stmt = stmt.where(Incident.number == int(term[4:]))
        else:
            stmt = stmt.where(Incident.title.ilike(f"%{term.replace('%', '').replace('_', '')}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(Incident.opened_at.desc()).offset(offset).limit(limit)).all()
    return list(items), total


def alert_counts(db: Session, incident_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not incident_ids:
        return {}
    rows = db.execute(
        select(IncidentAlert.incident_id, func.count())
        .where(IncidentAlert.incident_id.in_(incident_ids))
        .group_by(IncidentAlert.incident_id)
    ).all()
    return dict(rows)


def linked_alerts(db: Session, incident: Incident) -> list[Alert]:
    return list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident.id)
            .order_by(Alert.first_seen)
        ).all()
    )


def incidents_for_alert(db: Session, principal: Principal, alert_id: uuid.UUID) -> list[Incident]:
    return list(
        db.scalars(
            select(Incident)
            .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
            .where(
                IncidentAlert.alert_id == alert_id,
                Incident.organization_id == principal.organization_id,
            )
            .order_by(Incident.number)
        ).all()
    )


# ------------------------------------------------------------------ notes


def add_note(db: Session, principal: Principal, incident_id: uuid.UUID, body: str) -> IncidentNote:
    incident = get_incident(db, principal, incident_id, lock=True)
    note = IncidentNote(incident_id=incident.id, author_id=principal.user_id, body=body)
    db.add(note)
    db.flush()
    _history(db, incident, "note", "Note added", principal.user_id, note_id=str(note.id))
    _audit(db, principal, "incident.note", incident, note_id=str(note.id))
    db.commit()
    return note


def add_technique(
    db: Session, principal: Principal, incident_id: uuid.UUID, technique_id: str,
    confidence: str, note: str,
) -> None:  # fmt: skip
    """Record an analyst's judgement that the incident involved an ATT&CK technique."""
    incident = get_incident(db, principal, incident_id, lock=True)
    (tid,) = attack.validate_ids(db, [technique_id])
    attack.ensure_unique(db, incident.id, tid)
    db.add(
        IncidentTechnique(
            organization_id=incident.organization_id, incident_id=incident.id, technique_id=tid,
            confidence=confidence, note=note.strip(), mapped_by=principal.user_id,
        )
    )  # fmt: skip
    incident.updated_at = datetime.now(UTC)
    _history(db, incident, "technique", f"ATT&CK {tid} recorded ({confidence})",
             principal.user_id, technique_id=tid, confidence=confidence)  # fmt: skip
    _audit(db, principal, "incident.technique_add", incident, technique_id=tid,
           confidence=confidence)  # fmt: skip
    db.commit()


def remove_technique(
    db: Session, principal: Principal, incident_id: uuid.UUID, technique_id: str
) -> None:
    incident = get_incident(db, principal, incident_id, lock=True)
    tid = technique_id.strip().upper()
    row = db.get(IncidentTechnique, (incident.id, tid))
    if row is None:
        raise not_found("Technique is not recorded for this incident")
    db.delete(row)
    incident.updated_at = datetime.now(UTC)
    _history(db, incident, "technique", f"ATT&CK {tid} removed", principal.user_id,
             technique_id=tid)  # fmt: skip
    _audit(db, principal, "incident.technique_remove", incident, technique_id=tid)
    db.commit()


def notes(db: Session, incident: Incident) -> list[IncidentNote]:
    return list(
        db.scalars(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident.id)
            .order_by(IncidentNote.created_at)
        ).all()
    )


# ------------------------------------------------------------------ evidence


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()


def _store_evidence(
    db: Session,
    principal: Principal,
    incident: Incident,
    *,
    kind: str,
    name: str,
    description: str,
    content_type: str,
    content: bytes,
    source_ref: str | None,
) -> IncidentEvidence:
    digest = hashlib.sha256(content).hexdigest()
    evidence = IncidentEvidence(
        organization_id=incident.organization_id,
        incident_id=incident.id,
        kind=kind,
        name=name,
        description=description,
        content_type=content_type,
        size=len(content),
        sha256=digest,
        source_ref=source_ref,
        content=content,
        collected_by=principal.user_id,
    )
    db.add(evidence)
    db.flush()
    db.add(EvidenceCustody(evidence_id=evidence.id, actor_user_id=principal.user_id,
                           action="collected", sha256=digest, hash_matches=True,
                           ip_address=principal.ip_address))  # fmt: skip
    _history(db, incident, "evidence", f"Evidence added: {name} (sha256 {digest[:12]}…)",
             principal.user_id, evidence_id=str(evidence.id), sha256=digest)  # fmt: skip
    _audit(db, principal, "incident.evidence", incident, evidence_id=str(evidence.id),
           kind=kind, sha256=digest, size=len(content))  # fmt: skip
    return evidence


def add_file_evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, data: Any
) -> IncidentEvidence:
    incident = get_incident(db, principal, incident_id, lock=True)
    try:
        content = base64.b64decode(data.content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise bad_request("content_base64 is not valid base64", "invalid_base64") from exc
    limit = get_settings().evidence_max_bytes
    if len(content) > limit:
        raise bad_request(f"Evidence files can be at most {limit} bytes", "evidence_too_large")
    if not content:
        raise bad_request("The file is empty", "empty_file")
    if data.sha256 and data.sha256.lower() != hashlib.sha256(content).hexdigest():
        raise bad_request(
            "The SHA-256 you supplied does not match the uploaded content", "hash_mismatch"
        )
    evidence = _store_evidence(
        db, principal, incident, kind="file", name=data.name, description=data.description,
        content_type=data.content_type or "application/octet-stream", content=content,
        source_ref=None,
    )  # fmt: skip
    db.commit()
    return evidence


def add_event_evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, event_id: str, description: str
) -> IncidentEvidence:
    """Snapshot an event from the event store as it is now (canonical JSON, hashed)."""
    incident = get_incident(db, principal, incident_id, lock=True)
    event = event_service.get_event(db, principal, event_id)
    evidence = _store_evidence(
        db, principal, incident, kind="event", name=f"event-{event_id[:16]}.json",
        description=description, content_type="application/json", content=_canonical(event),
        source_ref=event_id,
    )  # fmt: skip
    db.commit()
    return evidence


def add_alert_evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, alert_id: uuid.UUID, description: str
) -> IncidentEvidence:
    incident = get_incident(db, principal, incident_id, lock=True)
    (alert,) = _org_alerts(db, principal, [alert_id])
    rule = db.get(DetectionRule, alert.rule_id)
    snapshot = {
        c.name: getattr(alert, c.name) for c in Alert.__table__.columns if c.name != "dedup_key"
    }
    snapshot["rule_name"] = rule.name if rule else None
    evidence = _store_evidence(
        db, principal, incident, kind="alert", name=f"alert-{str(alert.id)[:8]}.json",
        description=description, content_type="application/json", content=_canonical(snapshot),
        source_ref=str(alert.id),
    )  # fmt: skip
    db.commit()
    return evidence


def evidence_list(db: Session, incident: Incident) -> list[IncidentEvidence]:
    return list(
        db.scalars(
            select(IncidentEvidence)
            .where(IncidentEvidence.incident_id == incident.id)
            .order_by(IncidentEvidence.collected_at)
        ).all()
    )


def _evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, evidence_id: uuid.UUID
) -> tuple[Incident, IncidentEvidence]:
    incident = get_incident(db, principal, incident_id)
    evidence = db.get(IncidentEvidence, evidence_id)
    if evidence is None or evidence.incident_id != incident.id:
        raise not_found("Evidence not found")
    return incident, evidence


def download_evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, evidence_id: uuid.UUID
) -> tuple[IncidentEvidence, bytes, bool]:
    incident, evidence = _evidence(db, principal, incident_id, evidence_id)
    content = evidence.content
    digest = hashlib.sha256(content).hexdigest()
    ok = digest == evidence.sha256
    db.add(EvidenceCustody(evidence_id=evidence.id, actor_user_id=principal.user_id,
                           action="downloaded", sha256=digest, hash_matches=ok,
                           ip_address=principal.ip_address))  # fmt: skip
    _audit(db, principal, "incident.evidence_download", incident,
           evidence_id=str(evidence.id), hash_matches=ok)  # fmt: skip
    db.commit()
    return evidence, content, ok


def verify_evidence(
    db: Session, principal: Principal, incident_id: uuid.UUID, evidence_id: uuid.UUID
) -> dict[str, Any]:
    incident, evidence = _evidence(db, principal, incident_id, evidence_id)
    digest = hashlib.sha256(evidence.content).hexdigest()
    ok = digest == evidence.sha256
    db.add(EvidenceCustody(evidence_id=evidence.id, actor_user_id=principal.user_id,
                           action="verified", sha256=digest, hash_matches=ok,
                           ip_address=principal.ip_address))  # fmt: skip
    _history(db, incident, "evidence_verified",
             f"Evidence {evidence.name} verified: {'hash matches' if ok else 'HASH MISMATCH'}",
             principal.user_id, evidence_id=str(evidence.id), hash_matches=ok)  # fmt: skip
    db.commit()
    return {"evidence_id": evidence.id, "stored_sha256": evidence.sha256,
            "computed_sha256": digest, "hash_matches": ok}  # fmt: skip


def custody(db: Session, evidence_ids: list[uuid.UUID]) -> list[EvidenceCustody]:
    if not evidence_ids:
        return []
    return list(
        db.scalars(
            select(EvidenceCustody)
            .where(EvidenceCustody.evidence_id.in_(evidence_ids))
            .order_by(EvidenceCustody.created_at)
        ).all()
    )


# ------------------------------------------------------------------ timeline and report


def history(db: Session, incident: Incident) -> list[IncidentHistory]:
    return list(
        db.scalars(
            select(IncidentHistory)
            .where(IncidentHistory.incident_id == incident.id)
            .order_by(IncidentHistory.created_at)
        ).all()
    )


def _user_names(db: Session, org_id: uuid.UUID) -> dict[uuid.UUID, str]:
    rows = db.execute(select(User.id, User.full_name).where(User.organization_id == org_id))
    return dict(rows.all())


def timeline(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Analyst actions plus when the linked alerts' activity was observed, oldest first."""
    names = _user_names(db, incident.organization_id)
    items: list[dict[str, Any]] = [
        {
            "at": h.created_at,
            "kind": h.kind,
            "summary": h.summary,
            "actor": names.get(h.actor_user_id) if h.actor_user_id else None,
            "source": "analyst" if h.actor_user_id else "system",
        }
        for h in history(db, incident)
    ]
    for alert in linked_alerts(db, incident):
        items.append({"at": alert.first_seen, "kind": "activity_first_seen",
                      "summary": f"First event of alert: {alert.title}", "actor": None,
                      "source": "event"})  # fmt: skip
        if alert.last_seen != alert.first_seen:
            items.append({"at": alert.last_seen, "kind": "activity_last_seen",
                          "summary": f"Latest event of alert: {alert.title}", "actor": None,
                          "source": "event"})  # fmt: skip
    return sorted(items, key=lambda i: i["at"])


def report_markdown(db: Session, principal: Principal, incident_id: uuid.UUID) -> str:
    incident = get_incident(db, principal, incident_id)
    users = _user_names(db, incident.organization_id)
    alerts = linked_alerts(db, incident)
    lines = [
        f"# {ref(incident)}: {incident.title}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Status | {incident.status} |",
        f"| Severity | {incident.severity} |",
        f"| Classification | {incident.classification.replace('_', ' ')} |",
        f"| Assignee | {users.get(incident.assignee_id, '—') if incident.assignee_id else '—'} |",
        f"| Opened | {incident.opened_at.isoformat()} |",
        f"| Contained | {incident.contained_at.isoformat() if incident.contained_at else '—'} |",
        f"| Resolved | {incident.resolved_at.isoformat() if incident.resolved_at else '—'} |",
        f"| Closed | {incident.closed_at.isoformat() if incident.closed_at else '—'} |",
        "",
        "## Description",
        "",
        incident.description or "_None._",
        "",
        "## Resolution summary",
        "",
        incident.resolution_summary or "_Not resolved yet._",
        "",
        f"## Linked alerts ({len(alerts)})",
        "",
    ]
    lines += [
        f"- {a.title} — {a.severity}, {a.status}, {a.event_count} events, "
        f"{a.first_seen.isoformat()} to {a.last_seen.isoformat()}"
        + (" (synthetic test data)" if a.synthetic else "")
        for a in alerts
    ] or ["_None._"]
    techniques = attack.incident_techniques(db, incident.id)
    lines += ["", f"## MITRE ATT&CK techniques ({len(techniques)})", ""]
    lines += [
        f"- {t['technique_id']} {t['name'] or '(not in the loaded ATT&CK version)'}: "
        f"{t['confidence']}, recorded by {t['mapped_by_name'] or 'unknown'}"
        + (f" — {t['note']}" if t["note"] else "")
        for t in techniques
    ] or ["_None recorded._"]
    lines += ["", "## Evidence", ""]
    lines += [
        f"- {e.name} ({e.kind}, {e.size} bytes) sha256 `{e.sha256}` collected "
        f"{e.collected_at.isoformat()} by {users.get(e.collected_by, 'unknown')}"
        for e in evidence_list(db, incident)
    ] or ["_None._"]
    lines += ["", "## Notes", ""]
    lines += [
        f"- {n.created_at.isoformat()} {users.get(n.author_id, 'unknown')}: {n.body}"
        for n in notes(db, incident)
    ] or ["_None._"]
    lines += ["", "## Timeline", ""]
    lines += [
        f"- {i['at'].isoformat()} [{i['source']}] {i['summary']}"
        + (f" ({i['actor']})" if i["actor"] else "")
        for i in timeline(db, incident)
    ]
    lines += [
        "",
        "---",
        "Alerts are indicators that were reviewed by analysts; this report records the "
        "investigation and is not by itself proof of an attack or of its absence. "
        f"Generated {datetime.now(UTC).isoformat()} by Gyangmi Sentinel.",
        "",
    ]
    _audit(db, principal, "incident.report", incident)
    db.commit()
    return "\n".join(lines)


def stats(db: Session, org_id: uuid.UUID) -> dict[str, Any]:
    rows = db.execute(
        select(Incident.status, Incident.severity, func.count())
        .where(Incident.organization_id == org_id)
        .group_by(Incident.status, Incident.severity)
    ).all()
    open_by_severity = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    by_status = dict.fromkeys(("open", "investigating", "contained", "resolved", "closed"), 0)
    for status, severity, count in rows:
        by_status[status] += count
        if status in OPEN_STATUSES:
            open_by_severity[severity] += count
    mean_resolve = db.scalar(
        select(func.avg(func.extract("epoch", Incident.resolved_at - Incident.opened_at))).where(
            Incident.organization_id == org_id, Incident.resolved_at.is_not(None)
        )
    )
    unassigned = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org_id,
            Incident.status.in_(OPEN_STATUSES),
            Incident.assignee_id.is_(None),
        )
    )
    return {
        "open_by_severity": open_by_severity,
        "by_status": by_status,
        "open": sum(open_by_severity.values()),
        "unassigned_open": unassigned or 0,
        "mean_seconds_to_resolve": float(mean_resolve) if mean_resolve is not None else None,
    }
