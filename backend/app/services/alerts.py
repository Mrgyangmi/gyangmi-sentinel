"""Alert lifecycle: creation from detection matches (with deduplication and suppression),
triage (acknowledge, assign, comment, resolve, reopen), suppressions, escalation and
notifications."""

from __future__ import annotations

import hashlib
import json
import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import bad_request, conflict, not_found
from app.models import (
    Alert,
    AlertHistory,
    DetectionRule,
    Notification,
    Permission,
    Role,
    RuleTechnique,
    SuppressionRule,
    User,
)
from app.models.access import role_permissions, user_roles
from app.models.detection import OPEN_STATUSES, SEVERITY_RANK
from app.schemas.detection import AlertSuppress, SuppressionCreate
from app.services import audit
from app.services.detection.engine import Match, group_matches_conditions
from app.services.principal import Principal

MAX_STORED_EVIDENCE = 200


def dedup_key(rule_id: uuid.UUID, group: dict[str, Any]) -> str:
    raw = f"{rule_id}|{json.dumps(group, sort_keys=True, default=str)}"
    return hashlib.sha256(raw.encode()).hexdigest()


def risk_for(base: int, events: int) -> int:
    """Rule risk plus a small boost for volume (log scale), capped at 100."""
    return min(100, base + 5 * int(math.log2(max(events, 1))))


def _title(rule: DetectionRule, group: dict[str, Any]) -> str:
    if not group:
        return rule.name
    detail = ", ".join(f"{v}" for v in group.values())
    return f"{rule.name}: {detail}"[:300]


def _history(
    db: Session,
    alert: Alert,
    kind: str,
    *,
    actor: uuid.UUID | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    comment: str = "",
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AlertHistory(
            alert_id=alert.id,
            actor_user_id=actor,
            kind=kind,
            from_status=from_status,
            to_status=to_status,
            comment=comment,
            details=details or {},
        )
    )


def active_suppressions(db: Session, org_id: uuid.UUID, now: datetime) -> list[SuppressionRule]:
    return list(
        db.scalars(
            select(SuppressionRule).where(
                SuppressionRule.organization_id == org_id,
                SuppressionRule.is_active.is_(True),
                or_(SuppressionRule.expires_at.is_(None), SuppressionRule.expires_at > now),
            )
        ).all()
    )


def _find_suppression(
    rule: DetectionRule, group: dict[str, Any], suppressions: list[SuppressionRule]
) -> SuppressionRule | None:
    for s in suppressions:
        if (s.rule_id is None or s.rule_id == rule.id) and group_matches_conditions(
            group, s.conditions
        ):
            return s
    return None


def apply_match(
    db: Session,
    rule: DetectionRule,
    match: Match,
    suppressions: list[SuppressionRule],
    now: datetime,
) -> tuple[Alert, bool]:
    """Create a new alert or merge into the open one with the same rule and group.

    Returns (alert, created). Runs inside the caller's transaction.
    """
    key = dedup_key(rule.id, match.group)
    suppression = _find_suppression(rule, match.group, suppressions)
    alert = db.scalar(
        select(Alert)
        .where(
            Alert.organization_id == rule.organization_id,
            Alert.dedup_key == key,
            Alert.status.in_(OPEN_STATUSES),
        )
        .with_for_update()
    )
    if alert is None:
        status = "suppressed" if suppression else "new"
        alert = Alert(
            id=uuid.uuid4(),
            organization_id=rule.organization_id,
            rule_id=rule.id,
            rule_version=rule.current_version,
            title=_title(rule, match.group),
            severity=rule.severity,
            risk_score=risk_for(rule.risk_score, match.count),
            status=status,
            dedup_key=key,
            group_values=match.group,
            match_count=1,
            event_count=len(match.event_ids),
            evidence_event_ids=match.event_ids[:MAX_STORED_EVIDENCE],
            first_seen=match.first_seen,
            last_seen=match.last_seen,
            suppression_id=suppression.id if suppression else None,
            synthetic=match.synthetic,
            attack_techniques=list(
                db.scalars(
                    select(RuleTechnique.technique_id)
                    .where(RuleTechnique.rule_id == rule.id)
                    .order_by(RuleTechnique.technique_id)
                ).all()
            ),
        )
        db.add(alert)
        db.flush()
        _history(
            db,
            alert,
            "created",
            to_status=status,
            comment=match.summary,
            details={
                "rule_version": rule.current_version,
                "suppression_id": str(suppression.id) if suppression else None,
            },
        )
        return alert, True

    known = set(alert.evidence_event_ids)
    fresh = [e for e in match.event_ids if e not in known]
    alert.evidence_event_ids = (alert.evidence_event_ids + fresh)[:MAX_STORED_EVIDENCE]
    alert.event_count += len(fresh)
    alert.match_count += 1
    alert.last_seen = max(alert.last_seen, match.last_seen)
    alert.first_seen = min(alert.first_seen, match.first_seen)
    alert.risk_score = max(alert.risk_score, risk_for(rule.risk_score, alert.event_count))
    alert.synthetic = alert.synthetic and match.synthetic
    if alert.status == "suppressed" and suppression is None:
        alert.status, alert.suppression_id = "new", None
        _history(
            db,
            alert,
            "unsuppressed",
            from_status="suppressed",
            to_status="new",
            comment="The suppression no longer applies (expired or removed)",
        )
    _history(db, alert, "merged", comment=match.summary, details={"new_events": len(fresh)})
    return alert, False


# ------------------------------------------------------------------ notifications


def users_with_permission(db: Session, org_id: uuid.UUID, permission: str) -> list[User]:
    q = (
        select(User)
        .join(user_roles, user_roles.c.user_id == User.id)
        .join(Role, Role.id == user_roles.c.role_id)
        .join(role_permissions, role_permissions.c.role_id == Role.id)
        .join(Permission, Permission.id == role_permissions.c.permission_id)
        .where(
            User.organization_id == org_id, User.is_active.is_(True), Permission.code == permission
        )
        .distinct()
    )
    return list(db.scalars(q).all())


def notify(
    db: Session, org_id: uuid.UUID, users: list[User], kind: str, title: str, body: str, link: str
) -> list[tuple[str, str, str]]:
    """In-app notifications; returns (email, subject, text) tuples for optional e-mail."""
    mails = []
    for u in users:
        db.add(
            Notification(
                organization_id=org_id, user_id=u.id, kind=kind, title=title, body=body, link=link
            )
        )
        mails.append((u.email, title, f"{body}\n\nOpen: {get_settings().public_base_url}{link}"))
    return mails


def should_notify(severity: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[get_settings().alert_notify_min_severity]


def alert_notification(db: Session, alert: Alert) -> list[tuple[str, str, str]]:
    users = users_with_permission(db, alert.organization_id, "alerts:write")
    label = " [synthetic test data]" if alert.synthetic else ""
    return notify(
        db,
        alert.organization_id,
        users,
        "alert.created",
        f"[{alert.severity.upper()}] {alert.title}{label}",
        f"Risk {alert.risk_score}. Review the alert and its evidence; a detection is an "
        "indicator, not proof of an attack.",
        f"/alerts?id={alert.id}",
    )


def escalate_overdue(db: Session, now: datetime) -> list[tuple[str, str, str]]:
    """Mark new (unacknowledged) high/critical alerts past their deadline as escalated."""
    s = get_settings()
    deadlines = {
        "critical": s.alert_escalate_critical_minutes,
        "high": s.alert_escalate_high_minutes,
    }
    mails: list[tuple[str, str, str]] = []
    for severity, minutes in deadlines.items():
        overdue = db.scalars(
            select(Alert)
            .where(
                Alert.status == "new",
                Alert.severity == severity,
                Alert.escalated_at.is_(None),
                Alert.created_at < now - timedelta(minutes=minutes),
            )
            .with_for_update(skip_locked=True)
        ).all()
        for alert in overdue:
            alert.escalated_at = now
            _history(db, alert, "escalated", comment=f"Not acknowledged within {minutes} minutes")
            admins = users_with_permission(db, alert.organization_id, "users:write")
            mails += notify(
                db,
                alert.organization_id,
                admins,
                "alert.escalated",
                f"Escalated: {alert.title}",
                f"This {severity} alert has not been acknowledged for {minutes} minutes.",
                f"/alerts?id={alert.id}",
            )
    return mails


# ------------------------------------------------------------------ queries


def get_alert(db: Session, principal: Principal, alert_id: uuid.UUID, lock: bool = False) -> Alert:
    q = select(Alert).where(
        Alert.id == alert_id, Alert.organization_id == principal.organization_id
    )
    if lock:
        q = q.with_for_update()
    alert = db.scalar(q)
    if alert is None:
        raise not_found("Alert")
    return alert


def list_alerts(
    db: Session,
    principal: Principal,
    *,
    status: list[str] | None,
    severity: list[str] | None,
    rule_id: uuid.UUID | None,
    assignee: str | None,
    q: str | None,
    synthetic: bool | None,
    offset: int,
    limit: int,
) -> tuple[list[Alert], int]:
    stmt: Select = select(Alert).where(Alert.organization_id == principal.organization_id)
    if status:
        stmt = stmt.where(Alert.status.in_(status))
    if severity:
        stmt = stmt.where(Alert.severity.in_(severity))
    if rule_id:
        stmt = stmt.where(Alert.rule_id == rule_id)
    if assignee == "me":
        stmt = stmt.where(Alert.assignee_id == principal.user_id)
    elif assignee == "none":
        stmt = stmt.where(Alert.assignee_id.is_(None))
    elif assignee:
        try:
            stmt = stmt.where(Alert.assignee_id == uuid.UUID(assignee))
        except ValueError as exc:
            raise bad_request("assignee must be 'me', 'none' or a user id") from exc
    if q:
        stmt = stmt.where(Alert.title.ilike(f"%{q.replace('%', '').replace('_', '')}%"))
    if synthetic is not None:
        stmt = stmt.where(Alert.synthetic.is_(synthetic))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(Alert.last_seen.desc()).offset(offset).limit(limit)).all()
    return list(items), total


def alert_stats(db: Session, principal: Principal) -> dict[str, Any]:
    org = principal.organization_id
    by_status = dict(
        db.execute(
            select(Alert.status, func.count())
            .where(Alert.organization_id == org)
            .group_by(Alert.status)
        ).all()
    )
    open_by_sev = dict(
        db.execute(
            select(Alert.severity, func.count())
            .where(Alert.organization_id == org, Alert.status.in_(("new", "acknowledged")))
            .group_by(Alert.severity)
        ).all()
    )
    open_filter = (Alert.organization_id == org, Alert.status.in_(("new", "acknowledged")))
    unassigned = db.scalar(select(func.count()).where(*open_filter, Alert.assignee_id.is_(None)))
    escalated = db.scalar(select(func.count()).where(*open_filter, Alert.escalated_at.is_not(None)))
    return {
        "by_status": {
            s: by_status.get(s, 0) for s in ("new", "acknowledged", "resolved", "suppressed")
        },
        "open_by_severity": {
            s: open_by_sev.get(s, 0) for s in ("low", "medium", "high", "critical")
        },
        "unassigned_open": unassigned or 0,
        "escalated_open": escalated or 0,
    }


def history(db: Session, alert: Alert) -> list[AlertHistory]:
    return list(
        db.scalars(
            select(AlertHistory)
            .where(AlertHistory.alert_id == alert.id)
            .order_by(AlertHistory.created_at, AlertHistory.id)
        ).all()
    )


# ------------------------------------------------------------------ triage


def _audit(db: Session, principal: Principal, action: str, alert: Alert, **details: Any) -> None:
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action=action,
        target_type="alert",
        target_id=alert.id,
        details=details,
        ip_address=principal.ip_address,
    )


def acknowledge(db: Session, principal: Principal, alert_id: uuid.UUID, comment: str) -> Alert:
    alert = get_alert(db, principal, alert_id, lock=True)
    if alert.status != "new":
        raise conflict(f"Only new alerts can be acknowledged (status is {alert.status})")
    alert.status, alert.acknowledged_at = "acknowledged", datetime.now(UTC)
    if alert.assignee_id is None:
        alert.assignee_id = principal.user_id
    _history(
        db,
        alert,
        "status",
        actor=principal.user_id,
        from_status="new",
        to_status="acknowledged",
        comment=comment,
    )
    _audit(db, principal, "alert.acknowledge", alert)
    db.commit()
    return alert


def resolve(
    db: Session, principal: Principal, alert_id: uuid.UUID, resolution: str, comment: str
) -> Alert:
    alert = get_alert(db, principal, alert_id, lock=True)
    if alert.status not in ("new", "acknowledged"):
        raise conflict(f"Only open alerts can be resolved (status is {alert.status})")
    if resolution in ("false_positive", "benign") and not comment.strip():
        raise bad_request("Explain why this is a false positive or benign, so others can learn")
    old = alert.status
    alert.status, alert.resolution, alert.resolved_at = "resolved", resolution, datetime.now(UTC)
    _history(
        db,
        alert,
        "status",
        actor=principal.user_id,
        from_status=old,
        to_status="resolved",
        comment=comment,
        details={"resolution": resolution},
    )
    _audit(db, principal, "alert.resolve", alert, resolution=resolution)
    db.commit()
    return alert


def reopen(db: Session, principal: Principal, alert_id: uuid.UUID, comment: str) -> Alert:
    alert = get_alert(db, principal, alert_id, lock=True)
    if alert.status not in ("resolved", "suppressed"):
        raise conflict("Only resolved or suppressed alerts can be reopened")
    clash = db.scalar(
        select(Alert.id).where(
            Alert.organization_id == alert.organization_id,
            Alert.dedup_key == alert.dedup_key,
            Alert.status.in_(OPEN_STATUSES),
            Alert.id != alert.id,
        )
    )
    if clash:
        raise conflict("A newer open alert for the same rule and group already exists")
    old = alert.status
    alert.status, alert.resolution, alert.resolved_at, alert.suppression_id = (
        "new",
        None,
        None,
        None,
    )
    _history(
        db,
        alert,
        "status",
        actor=principal.user_id,
        from_status=old,
        to_status="new",
        comment=comment,
    )
    _audit(db, principal, "alert.reopen", alert)
    db.commit()
    return alert


def assign(
    db: Session, principal: Principal, alert_id: uuid.UUID, assignee_id: uuid.UUID | None
) -> Alert:
    alert = get_alert(db, principal, alert_id, lock=True)
    name = None
    if assignee_id is not None:
        user = db.scalar(
            select(User).where(
                User.id == assignee_id,
                User.organization_id == principal.organization_id,
                User.is_active.is_(True),
            )
        )
        if user is None or "alerts:write" not in user.permission_codes:
            raise bad_request("The assignee must be an active user who can triage alerts")
        name = user.full_name
    alert.assignee_id = assignee_id
    _history(
        db,
        alert,
        "assigned",
        actor=principal.user_id,
        details={"assignee_id": str(assignee_id) if assignee_id else None, "name": name},
    )
    _audit(
        db, principal, "alert.assign", alert, assignee_id=str(assignee_id) if assignee_id else None
    )
    if assignee_id and assignee_id != principal.user_id:
        db.add(
            Notification(
                organization_id=alert.organization_id,
                user_id=assignee_id,
                kind="alert.assigned",
                title=f"Assigned to you: {alert.title}",
                body="",
                link=f"/alerts?id={alert.id}",
            )
        )
    db.commit()
    return alert


def comment(db: Session, principal: Principal, alert_id: uuid.UUID, text: str) -> Alert:
    if not text.strip():
        raise bad_request("Comment is empty")
    alert = get_alert(db, principal, alert_id)
    _history(db, alert, "comment", actor=principal.user_id, comment=text)
    db.commit()
    return alert


def suppress_alert(
    db: Session, principal: Principal, alert_id: uuid.UUID, body: AlertSuppress
) -> Alert:
    alert = get_alert(db, principal, alert_id, lock=True)
    if alert.status not in ("new", "acknowledged"):
        raise conflict("Only open alerts can be suppressed")
    if not alert.group_values:
        raise bad_request(
            "This alert has no group values to suppress on; create a suppression manually"
        )
    conditions = {k: str(v) for k, v in alert.group_values.items()}
    sup = create_suppression(
        db,
        principal,
        SuppressionCreate(
            rule_id=None if body.all_rules else alert.rule_id,
            conditions=conditions,
            reason=body.reason,
            expires_in_hours=body.expires_in_hours,
        ),
        commit=False,
    )
    old = alert.status
    alert.status, alert.suppression_id = "suppressed", sup.id
    _history(
        db,
        alert,
        "status",
        actor=principal.user_id,
        from_status=old,
        to_status="suppressed",
        comment=body.reason,
        details={"suppression_id": str(sup.id)},
    )
    _audit(db, principal, "alert.suppress", alert, suppression_id=str(sup.id))
    db.commit()
    return alert


# ------------------------------------------------------------------ suppressions


def create_suppression(
    db: Session, principal: Principal, body: SuppressionCreate, commit: bool = True
) -> SuppressionRule:
    if body.rule_id is not None:
        exists = db.scalar(
            select(DetectionRule.id).where(
                DetectionRule.id == body.rule_id,
                DetectionRule.organization_id == principal.organization_id,
            )
        )
        if exists is None:
            raise not_found("Detection rule")
    expires = (
        datetime.now(UTC) + timedelta(hours=body.expires_in_hours)
        if body.expires_in_hours
        else None
    )
    sup = SuppressionRule(
        organization_id=principal.organization_id,
        rule_id=body.rule_id,
        conditions=body.conditions,
        reason=body.reason,
        expires_at=expires,
        created_by=principal.user_id,
    )
    db.add(sup)
    db.flush()
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="suppression.create",
        target_type="suppression",
        target_id=sup.id,
        details={
            "conditions": body.conditions,
            "rule_id": str(body.rule_id) if body.rule_id else None,
            "reason": body.reason,
        },
        ip_address=principal.ip_address,
    )
    if commit:
        db.commit()
    return sup


def list_suppressions(db: Session, principal: Principal) -> list[SuppressionRule]:
    return list(
        db.scalars(
            select(SuppressionRule)
            .where(SuppressionRule.organization_id == principal.organization_id)
            .order_by(SuppressionRule.created_at.desc())
        ).all()
    )


def deactivate_suppression(db: Session, principal: Principal, sup_id: uuid.UUID) -> SuppressionRule:
    sup = db.scalar(
        select(SuppressionRule).where(
            SuppressionRule.id == sup_id,
            SuppressionRule.organization_id == principal.organization_id,
        )
    )
    if sup is None:
        raise not_found("Suppression")
    sup.is_active = False
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="suppression.deactivate",
        target_type="suppression",
        target_id=sup.id,
        ip_address=principal.ip_address,
    )
    db.commit()
    return sup


# ------------------------------------------------------------------ in-app notifications


def list_notifications(db: Session, principal: Principal, limit: int = 30) -> dict[str, Any]:
    mine = (
        Notification.organization_id == principal.organization_id,
        Notification.user_id == principal.user_id,
    )
    items = db.scalars(
        select(Notification).where(*mine).order_by(Notification.created_at.desc()).limit(limit)
    ).all()
    unread = db.scalar(select(func.count()).where(*mine, Notification.read_at.is_(None))) or 0
    return {"items": list(items), "unread": unread}


def mark_read(db: Session, principal: Principal, notification_id: uuid.UUID | None) -> None:
    stmt = update(Notification).where(
        Notification.organization_id == principal.organization_id,
        Notification.user_id == principal.user_id,
        Notification.read_at.is_(None),
    )
    if notification_id is not None:
        stmt = stmt.where(Notification.id == notification_id)
    db.execute(stmt.values(read_at=datetime.now(UTC)))
    db.commit()
