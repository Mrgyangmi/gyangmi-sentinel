"""Automated response: playbooks run as a sequence of logged steps against an alert or incident.

Safety model (see docs/KNOWN_LIMITATIONS.md):
- Sentinel performs only actions inside Sentinel (notify, comment, assign, create incident)
  and, after approval, an outbound webhook (for example to create a ticket).
- Disruptive work on hosts, networks or accounts (isolation, blocking, disabling) is never
  executed by Sentinel. It is a *manual task*: after approval a person performs it with their
  own authorized tools and marks it done, with a note.
- Steps that need approval wait until a second person with `response:approve` approves them.
  The requester cannot approve their own request.
- Every step records its status, output, error and timing; every decision is audited.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError, bad_request, conflict, forbidden, not_found
from app.models import (
    Alert,
    DetectionRule,
    Incident,
    ResponseExecution,
    ResponsePlaybook,
    ResponseStepRun,
    User,
)
from app.models.detection import SEVERITY_RANK
from app.schemas.incidents import IncidentCreate, IncidentUpdate
from app.services import alerts as alert_service
from app.services import audit, intel
from app.services import incidents as incident_service
from app.services.detection.runner import send_mails
from app.services.principal import Principal

FINISHED = ("completed", "failed", "rejected", "cancelled", "rolled_back")
AUTOMATIC_LOOKBACK = timedelta(hours=24)
WEBHOOK_TIMEOUT = 10
CLASSIFICATIONS = set(IncidentCreate.model_fields["classification"].annotation.__args__)  # type: ignore[union-attr]
AUDIENCES = {
    "triage": "alerts:write",
    "incident": "incidents:write",
    "approvers": "response:approve",
}
MANUAL_KINDS = ("isolate_host", "block_ip", "disable_account", "reset_credentials", "other")

ACTIONS: dict[str, dict[str, Any]] = {
    "notify": {
        "label": "Notify people",
        "description": "In-app notification (and e-mail when SMTP is configured).",
        "requires_approval": "no",
        "reversible": False,
        "params": {"message": "text, placeholders {title} {severity} {target} {playbook}",
                   "audience": "triage | incident | approvers"},
    },
    "add_comment": {
        "label": "Add a comment",
        "description": "Alert comment or incident note.",
        "requires_approval": "no",
        "reversible": False,
        "params": {"text": "text with placeholders"},
    },
    "assign": {
        "label": "Assign",
        "description": "Assign the alert or incident to a user.",
        "requires_approval": "no",
        "reversible": True,
        "params": {"to": "requester | a user id"},
    },
    "create_incident": {
        "label": "Create incident",
        "description": "Open an incident for the alert (or reuse an open one that has it).",
        "requires_approval": "no",
        "reversible": False,
        "params": {"classification": "incident classification", "title": "optional template"},
    },
    "webhook": {
        "label": "Send webhook (ticket)",
        "description": "POST a JSON summary to an https endpoint, for example a ticketing "
        "system. Data leaves Sentinel, so it always needs approval.",
        "requires_approval": "always",
        "reversible": False,
        "params": {"url": "https URL (public address)", "include_details": "true | false"},
    },
    "manual_task": {
        "label": "Manual task",
        "description": "Work a person performs outside Sentinel (for example isolating a "
        "host in your EDR console). Sentinel never performs it; disruptive tasks need approval.",
        "requires_approval": "when disruptive (default)",
        "reversible": False,
        "params": {"instructions": "text", "kind": " | ".join(MANUAL_KINDS),
                   "disruptive": "true (default) | false"},
    },
}  # fmt: skip


def mask_url(url: str) -> str:
    """Show where a webhook goes without its query string (which may hold a token)."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path,
                                    "…" if parts.query else "", ""))  # fmt: skip


class StepError(Exception):
    """A step failed; the message is stored on the step."""


# ------------------------------------------------------------------ validation


def _text(params: dict[str, Any], key: str, limit: int, required: bool = True) -> str:
    value = params.get(key, "")
    if not isinstance(value, str):
        raise bad_request(f"'{key}' must be text", "invalid_step")
    value = value.strip()
    if required and not value:
        raise bad_request(f"'{key}' is required", "invalid_step")
    if len(value) > limit:
        raise bad_request(f"'{key}' is longer than {limit} characters", "invalid_step")
    return value


def _bool(params: dict[str, Any], key: str, default: bool) -> bool:
    value = params.get(key, default)
    if not isinstance(value, bool):
        raise bad_request(f"'{key}' must be true or false", "invalid_step")
    return value


def validate_steps(db: Session, org_id: uuid.UUID, steps: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, step in enumerate(steps, start=1):
        p = step.params
        try:
            if step.action == "notify":
                audience = p.get("audience", "triage")
                if audience not in AUDIENCES:
                    raise bad_request("'audience' must be triage, incident or approvers",
                                      "invalid_step")  # fmt: skip
                params: dict[str, Any] = {"message": _text(p, "message", 1000),
                                          "audience": audience}  # fmt: skip
            elif step.action == "add_comment":
                params = {"text": _text(p, "text", 2000)}
            elif step.action == "assign":
                to = _text(p, "to", 64)
                if to != "requester":
                    try:
                        user_id = uuid.UUID(to)
                    except ValueError as exc:
                        raise bad_request("'to' must be 'requester' or a user id",
                                          "invalid_step") from exc  # fmt: skip
                    user = db.get(User, user_id)
                    if user is None or user.organization_id != org_id:
                        raise bad_request("'to' is not a user in this organization", "invalid_step")
                params = {"to": to}
            elif step.action == "create_incident":
                classification = p.get("classification", "other")
                if classification not in CLASSIFICATIONS:
                    raise bad_request("unknown incident classification", "invalid_step")
                params = {"classification": classification,
                          "title": _text(p, "title", 255, required=False)}  # fmt: skip
            elif step.action == "webhook":
                url = _text(p, "url", 2000)
                try:
                    intel.check_feed_url(url, resolve=False)
                except intel.FeedError as exc:
                    raise bad_request(str(exc).replace("feed URL", "webhook URL"),
                                      "invalid_step") from exc  # fmt: skip
                params = {"url": url, "include_details": _bool(p, "include_details", False)}
            else:  # manual_task
                kind = p.get("kind", "other")
                if kind not in MANUAL_KINDS:
                    raise bad_request(f"'kind' must be one of {', '.join(MANUAL_KINDS)}",
                                      "invalid_step")  # fmt: skip
                params = {"instructions": _text(p, "instructions", 2000), "kind": kind,
                          "disruptive": _bool(p, "disruptive", True)}  # fmt: skip
            extra = set(p) - set(params) - {"include_details", "disruptive", "title", "audience"}
            if extra:
                raise bad_request(f"unknown parameter(s): {', '.join(sorted(extra))}",
                                  "invalid_step")  # fmt: skip
        except AppError as exc:
            exc.message = f"Step {i} ({step.name}): {exc.message}"
            raise
        approval = (
            step.require_approval
            or step.action == "webhook"
            or (step.action == "manual_task" and params["disruptive"])
        )
        out.append({"action": step.action, "name": step.name, "params": params,
                    "continue_on_error": step.continue_on_error,
                    "require_approval": step.require_approval,
                    "requires_approval": approval})  # fmt: skip
    return out


# ------------------------------------------------------------------ playbooks


def _audit(db: Session, p: Principal | None, org_id: uuid.UUID, action: str, target_type: str,
           target_id: Any, /, **details: Any) -> None:  # fmt: skip
    audit.record(
        db, organization_id=org_id, actor_user_id=p.user_id if p else None, action=action,
        target_type=target_type, target_id=target_id, details=details,
        ip_address=p.ip_address if p else None,
    )  # fmt: skip


def _check_trigger(db: Session, org_id: uuid.UUID, trigger: str, rule_id: uuid.UUID | None) -> None:
    if rule_id is not None:
        rule = db.get(DetectionRule, rule_id)
        if rule is None or rule.organization_id != org_id:
            raise bad_request("The trigger rule is not a rule in this organization")
    if trigger == "manual" and rule_id is not None:
        raise bad_request("A rule filter needs the 'alert' trigger")


def list_playbooks(db: Session, principal: Principal) -> list[ResponsePlaybook]:
    return list(
        db.scalars(
            select(ResponsePlaybook)
            .where(ResponsePlaybook.organization_id == principal.organization_id)
            .order_by(ResponsePlaybook.name)
        ).all()
    )


def get_playbook(db: Session, principal: Principal, playbook_id: uuid.UUID) -> ResponsePlaybook:
    pb = db.get(ResponsePlaybook, playbook_id)
    if pb is None or pb.organization_id != principal.organization_id:
        raise not_found("Playbook")
    return pb


def _name_taken(db: Session, org_id: uuid.UUID, name: str, exclude: uuid.UUID | None) -> bool:
    stmt = select(ResponsePlaybook.id).where(
        ResponsePlaybook.organization_id == org_id,
        func.lower(ResponsePlaybook.name) == name.lower(),
    )
    if exclude:
        stmt = stmt.where(ResponsePlaybook.id != exclude)
    return db.scalar(stmt) is not None


def create_playbook(db: Session, principal: Principal, data: Any) -> ResponsePlaybook:
    org = principal.organization_id
    if _name_taken(db, org, data.name, None):
        raise conflict("A playbook with this name already exists")
    _check_trigger(db, org, data.trigger, data.trigger_rule_id)
    pb = ResponsePlaybook(
        organization_id=org, name=data.name, description=data.description, trigger=data.trigger,
        trigger_min_severity=data.trigger_min_severity if data.trigger == "alert" else None,
        trigger_rule_id=data.trigger_rule_id, steps=validate_steps(db, org, data.steps),
        is_enabled=data.is_enabled, created_by=principal.user_id,
    )  # fmt: skip
    db.add(pb)
    db.flush()
    _audit(db, principal, org, "response.playbook_create", "playbook", pb.id, name=pb.name,
           trigger=pb.trigger, steps=[s["action"] for s in pb.steps])  # fmt: skip
    db.commit()
    return pb


def update_playbook(
    db: Session, principal: Principal, playbook_id: uuid.UUID, data: Any
) -> ResponsePlaybook:
    pb = get_playbook(db, principal, playbook_id)
    changes = data.model_dump(exclude_unset=True)
    if "name" in changes and _name_taken(db, pb.organization_id, changes["name"], pb.id):
        raise conflict("A playbook with this name already exists")
    trigger = changes.get("trigger", pb.trigger)
    rule_id = changes.get("trigger_rule_id", pb.trigger_rule_id)
    _check_trigger(db, pb.organization_id, trigger, rule_id)
    if "steps" in changes:
        # The API shows webhook URLs without their query string. When an editor sends such a
        # masked URL back unchanged, keep the stored URL (and its token).
        stored = {
            mask_url(s["params"]["url"]): s["params"]["url"]
            for s in pb.steps
            if s["action"] == "webhook" and "url" in s.get("params", {})
        }
        for step in data.steps:
            url = step.params.get("url") if step.action == "webhook" else None
            if isinstance(url, str) and url in stored:
                step.params = {**step.params, "url": stored[url]}
        changes["steps"] = validate_steps(db, pb.organization_id, data.steps)
    for key, value in changes.items():
        setattr(pb, key, value)
    if trigger == "manual":
        pb.trigger_min_severity = None
    pb.version += 1
    _audit(db, principal, pb.organization_id, "response.playbook_update", "playbook", pb.id,
           fields=sorted(changes), version=pb.version)  # fmt: skip
    db.commit()
    return pb


def delete_playbook(db: Session, principal: Principal, playbook_id: uuid.UUID) -> None:
    pb = get_playbook(db, principal, playbook_id)
    active = db.scalar(
        select(func.count()).where(
            ResponseExecution.playbook_id == pb.id, ResponseExecution.status.not_in(FINISHED)
        )
    )
    if active:
        raise conflict("The playbook has unfinished runs; finish or cancel them first")
    _audit(db, principal, pb.organization_id, "response.playbook_delete", "playbook", pb.id,
           name=pb.name)  # fmt: skip
    db.delete(pb)
    db.commit()


# ------------------------------------------------------------------ executions


def _target(db: Session, org_id: uuid.UUID, target_type: str, target_id: uuid.UUID) -> Any:
    model = Alert if target_type == "alert" else Incident
    obj = db.get(model, target_id)
    if obj is None or obj.organization_id != org_id:
        raise not_found(target_type.capitalize())
    return obj


def _label(target_type: str, obj: Any) -> str:
    if target_type == "incident":
        return f"{incident_service.ref(obj)}: {obj.title}"[:300]
    return obj.title[:300]


def _actor(execution: ResponseExecution) -> Principal:
    """Steps act on behalf of the requester (or the system for automatic runs). Permission
    checks happened when the run was requested; history entries name the requester."""
    return Principal(
        user_id=execution.requested_by,  # type: ignore[arg-type]
        organization_id=execution.organization_id,
        session_id=uuid.UUID(int=0),
        email="response-playbook",
        permissions=frozenset(),
    )


def start(
    db: Session,
    principal: Principal | None,
    playbook: ResponsePlaybook,
    target_type: str,
    target_id: uuid.UUID,
    reason: str = "",
    mode: str = "manual",
) -> ResponseExecution:
    if not playbook.is_enabled:
        raise bad_request("The playbook is disabled")
    target = _target(db, playbook.organization_id, target_type, target_id)
    if target_type == "incident" and any(s["action"] == "create_incident" for s in playbook.steps):
        raise bad_request("This playbook creates an incident; run it on an alert")
    execution = ResponseExecution(
        organization_id=playbook.organization_id, playbook_id=playbook.id,
        playbook_name=playbook.name, playbook_version=playbook.version, target_type=target_type,
        target_id=target.id, target_label=_label(target_type, target), mode=mode,
        status="running", reason=reason, requested_by=principal.user_id if principal else None,
    )  # fmt: skip
    db.add(execution)
    db.flush()
    for position, step in enumerate(playbook.steps, start=1):
        db.add(
            ResponseStepRun(
                execution_id=execution.id, position=position, action=step["action"],
                name=step["name"], params=step["params"],
                requires_approval=step["requires_approval"],
                continue_on_error=step["continue_on_error"],
            )
        )  # fmt: skip
    _audit(db, principal, execution.organization_id, "response.execution_start", "execution",
           execution.id, playbook=playbook.name, target=target_type,
           target_ref=str(target.id), mode=mode)  # fmt: skip
    db.commit()
    advance(db, execution)
    return execution


def steps(db: Session, execution_id: uuid.UUID) -> list[ResponseStepRun]:
    return list(
        db.scalars(
            select(ResponseStepRun)
            .where(ResponseStepRun.execution_id == execution_id)
            .order_by(ResponseStepRun.position)
        ).all()
    )


def _finish(db: Session, execution: ResponseExecution, status: str) -> None:
    now = datetime.now(UTC)
    for s in steps(db, execution.id):
        if s.status in ("pending", "awaiting_approval", "manual_pending"):
            s.status = "skipped"
            s.finished_at = now
    execution.status = status
    execution.finished_at = now


def _notify_approvers(db: Session, execution: ResponseExecution, step: ResponseStepRun) -> None:
    users = [
        u
        for u in alert_service.users_with_permission(
            db, execution.organization_id, "response:approve"
        )
        if u.id != execution.requested_by
    ]
    mails = alert_service.notify(
        db, execution.organization_id, users, "response.approval",
        f"Approval needed: {step.name}",
        f"Playbook '{execution.playbook_name}' on {execution.target_label} waits for approval.",
        f"/response?execution={execution.id}",
    )  # fmt: skip
    db.flush()
    send_mails(mails)


def advance(db: Session, execution: ResponseExecution) -> ResponseExecution:
    """Run steps in order until the playbook finishes or must wait for a person."""
    for step in steps(db, execution.id):
        if step.status in ("succeeded", "failed", "skipped", "rolled_back"):
            continue
        if step.status == "manual_pending":
            execution.status = "waiting_manual"
            db.commit()
            return execution
        if step.requires_approval and step.decided_by is None:
            if step.status != "awaiting_approval":
                step.status = "awaiting_approval"
                execution.status = "awaiting_approval"
                _notify_approvers(db, execution, step)
            db.commit()
            return execution
        execution.status = "running"
        step.started_at = datetime.now(UTC)
        try:
            output, rollback = _perform(db, execution, step)
        except StepError as exc:
            db.rollback()
            step = db.get(ResponseStepRun, step.id)  # type: ignore[assignment]
            execution = db.get(ResponseExecution, execution.id)  # type: ignore[assignment]
            step.status = "failed"
            step.error = str(exc)[:2000]
            step.finished_at = datetime.now(UTC)
            _audit(db, None, execution.organization_id, "response.step_failed", "execution",
                   execution.id, step=step.position, action=step.action,
                   error=step.error)  # fmt: skip
            if step.continue_on_error:
                db.commit()
                continue
            _finish(db, execution, "failed")
            db.commit()
            return execution
        # Actions may commit; reload our rows before writing the result.
        step = db.get(ResponseStepRun, step.id)  # type: ignore[assignment]
        execution = db.get(ResponseExecution, execution.id)  # type: ignore[assignment]
        step.output = output
        step.rollback = rollback
        if step.action == "manual_task":
            step.status = "manual_pending"
            execution.status = "waiting_manual"
            db.commit()
            return execution
        step.status = "succeeded"
        step.finished_at = datetime.now(UTC)
        db.commit()
    execution.status = "completed"
    execution.finished_at = datetime.now(UTC)
    db.commit()
    return execution


_PLACEHOLDER = re.compile(r"\{(title|severity|target|playbook)\}")


def _render(template: str, execution: ResponseExecution, target: Any) -> str:
    values = {"title": target.title, "severity": target.severity,
              "target": execution.target_label, "playbook": execution.playbook_name}  # fmt: skip
    return _PLACEHOLDER.sub(lambda m: str(values[m.group(1)]), template)


def _perform(
    db: Session, execution: ResponseExecution, step: ResponseStepRun
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    target = _target(db, execution.organization_id, execution.target_type, execution.target_id)
    actor = _actor(execution)
    p = step.params
    try:
        if step.action == "notify":
            users = alert_service.users_with_permission(
                db, execution.organization_id, AUDIENCES[p["audience"]]
            )
            link = (f"/alerts?id={target.id}" if execution.target_type == "alert"
                    else f"/incidents/{target.id}")  # fmt: skip
            mails = alert_service.notify(
                db, execution.organization_id, users, "response.notify",
                _render(p["message"], execution, target)[:300],
                f"From playbook '{execution.playbook_name}'.", link,
            )  # fmt: skip
            db.commit()
            return {"recipients": len(users), "emails_sent": send_mails(mails)}, None
        if step.action == "add_comment":
            text = _render(p["text"], execution, target)
            if execution.target_type == "alert":
                alert_service.comment(db, actor, target.id, f"[{execution.playbook_name}] {text}")
            else:
                incident_service.add_note(db, actor, target.id,
                                          f"[{execution.playbook_name}] {text}")  # fmt: skip
            return {"text": text}, None
        if step.action == "assign":
            user_id = execution.requested_by if p["to"] == "requester" else uuid.UUID(p["to"])
            if user_id is None:
                raise StepError("'requester' cannot be used in an automatic run")
            previous = target.assignee_id
            if execution.target_type == "alert":
                alert_service.assign(db, actor, target.id, user_id)
            else:
                incident_service.update_incident(db, actor, target.id,
                                                 IncidentUpdate(assignee_id=user_id))  # fmt: skip
            user = db.get(User, user_id)
            return (
                {"assignee": user.full_name if user else str(user_id)},
                {"assignee_id": str(previous) if previous else None},
            )
        if step.action == "create_incident":
            for existing in incident_service.incidents_for_alert(db, actor, target.id):
                if existing.status not in ("resolved", "closed"):
                    return {"incident_id": str(existing.id), "ref": incident_service.ref(existing),
                            "reused": True}, None  # fmt: skip
            title = _render(p.get("title") or "{title}", execution, target)[:255] or target.title
            incident = incident_service.create_incident(db, actor, IncidentCreate(
                title=title if len(title) >= 3 else f"Incident: {title}",
                classification=p["classification"], alert_ids=[target.id],
                description=f"Opened by response playbook '{execution.playbook_name}'.",
            ))  # fmt: skip
            return {"incident_id": str(incident.id), "ref": incident_service.ref(incident),
                    "reused": False}, None  # fmt: skip
        if step.action == "webhook":
            return _webhook(execution, step, target), None
        # manual_task: Sentinel records the task; a person performs it.
        return {"instructions": _render(p["instructions"], execution, target),
                "kind": p["kind"]}, None  # fmt: skip
    except AppError as exc:
        raise StepError(exc.message) from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise StepError("the webhook answered with a redirect, which is not followed")


def _webhook(execution: ResponseExecution, step: ResponseStepRun, target: Any) -> dict[str, Any]:
    url = step.params["url"]
    try:
        intel.check_feed_url(url)
    except intel.FeedError as exc:
        raise StepError(str(exc).replace("feed URL", "webhook URL")) from exc
    body: dict[str, Any] = {
        "source": "gyangmi-sentinel",
        "playbook": execution.playbook_name,
        "execution_id": str(execution.id),
        "target": {"type": execution.target_type, "id": str(target.id),
                   "label": execution.target_label, "severity": target.severity},
        "link": f"{get_settings().public_base_url}/"
        + ("alerts?id=" if execution.target_type == "alert" else "incidents/") + str(target.id),
    }  # fmt: skip
    if step.params.get("include_details") and execution.target_type == "alert":
        body["details"] = {"group": target.group_values, "event_count": target.event_count,
                           "first_seen": target.first_seen.isoformat(),
                           "last_seen": target.last_seen.isoformat(),
                           "synthetic": target.synthetic}  # fmt: skip
    request = urllib.request.Request(  # noqa: S310 - scheme checked by check_feed_url
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "GyangmiSentinel-response/1"},
    )  # fmt: skip
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=WEBHOOK_TIMEOUT) as resp:  # noqa: S310
            status = resp.status
            resp.read(4096)
    except urllib.error.HTTPError as exc:
        raise StepError(f"the webhook answered {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise StepError(f"cannot reach the webhook: {exc}") from exc
    return {"status_code": status, "host": urllib.parse.urlsplit(url).hostname}


def get_execution(
    db: Session, principal: Principal, execution_id: uuid.UUID, lock: bool = False
) -> ResponseExecution:
    stmt = select(ResponseExecution).where(
        ResponseExecution.id == execution_id,
        ResponseExecution.organization_id == principal.organization_id,
    )
    if lock:
        stmt = stmt.with_for_update()
    execution = db.scalar(stmt)
    if execution is None:
        raise not_found("Response run")
    return execution


def list_executions(
    db: Session,
    principal: Principal,
    *,
    status: list[str],
    target_id: uuid.UUID | None,
    offset: int,
    limit: int,
) -> tuple[list[ResponseExecution], int]:
    stmt = select(ResponseExecution).where(
        ResponseExecution.organization_id == principal.organization_id
    )
    if status:
        stmt = stmt.where(ResponseExecution.status.in_(status))
    if target_id:
        stmt = stmt.where(ResponseExecution.target_id == target_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(
        stmt.order_by(ResponseExecution.created_at.desc()).offset(offset).limit(limit)
    )
    return list(items.all()), total


def _waiting_step(db: Session, execution: ResponseExecution, status: str) -> ResponseStepRun:
    for s in steps(db, execution.id):
        if s.status == status:
            return s
    raise conflict("No step is waiting for this")


def can_decide(principal: Principal, execution: ResponseExecution) -> bool:
    return (
        principal.has("response:approve")
        and execution.status == "awaiting_approval"
        and execution.requested_by != principal.user_id
    )


def decide(
    db: Session, principal: Principal, execution_id: uuid.UUID, approve: bool, reason: str
) -> ResponseExecution:
    execution = get_execution(db, principal, execution_id, lock=True)
    if execution.status != "awaiting_approval":
        raise conflict("This run is not waiting for approval")
    if execution.requested_by == principal.user_id:
        raise forbidden("You cannot approve or reject your own request; another approver must")
    step = _waiting_step(db, execution, "awaiting_approval")
    step.decided_by = principal.user_id
    step.decided_at = datetime.now(UTC)
    step.decision_reason = reason
    _audit(db, principal, execution.organization_id,
           "response.approve" if approve else "response.reject", "execution", execution.id,
           step=step.position, action=step.action, name=step.name, reason=reason)  # fmt: skip
    if approve:
        step.status = "pending"
        db.commit()
        return advance(db, execution)
    step.status = "rejected"
    step.finished_at = datetime.now(UTC)
    _finish(db, execution, "rejected")
    db.commit()
    return execution


def complete_manual(
    db: Session, principal: Principal, execution_id: uuid.UUID, position: int, note: str
) -> ResponseExecution:
    execution = get_execution(db, principal, execution_id, lock=True)
    step = _waiting_step(db, execution, "manual_pending")
    if step.position != position:
        raise conflict("That step is not the one waiting for completion")
    step.status = "succeeded"
    step.completed_by = principal.user_id
    step.output = {**step.output, "completion_note": note}
    step.finished_at = datetime.now(UTC)
    _audit(db, principal, execution.organization_id, "response.manual_done", "execution",
           execution.id, step=step.position, name=step.name, note=note)  # fmt: skip
    db.commit()
    return advance(db, execution)


def cancel(
    db: Session, principal: Principal, execution_id: uuid.UUID, reason: str
) -> ResponseExecution:
    execution = get_execution(db, principal, execution_id, lock=True)
    if execution.status in FINISHED:
        raise conflict("This run has already finished")
    execution.reason = f"{execution.reason}\nCancelled: {reason}".strip()
    _finish(db, execution, "cancelled")
    _audit(db, principal, execution.organization_id, "response.cancel", "execution",
           execution.id, reason=reason)  # fmt: skip
    db.commit()
    return execution


def rollback(
    db: Session, principal: Principal, execution_id: uuid.UUID, reason: str
) -> ResponseExecution:
    """Undo the reversible steps (assignments), newest first. Other steps stay as they were
    and are listed as not reversible."""
    execution = get_execution(db, principal, execution_id, lock=True)
    if execution.status not in ("completed", "failed", "cancelled"):
        raise conflict("Only finished runs can be rolled back")
    reversible = [s for s in steps(db, execution.id) if s.status == "succeeded" and s.rollback]
    if not reversible:
        raise conflict("This run has no reversible steps")
    actor = principal
    undone = []
    for step in reversed(reversible):
        previous = step.rollback["assignee_id"] if step.rollback else None
        prev_id = uuid.UUID(previous) if previous else None
        try:
            if execution.target_type == "alert":
                alert_service.assign(db, actor, execution.target_id, prev_id)
            else:
                incident_service.update_incident(db, actor, execution.target_id,
                                                 IncidentUpdate(assignee_id=prev_id))  # fmt: skip
        except AppError as exc:
            db.rollback()
            raise conflict(f"Rollback of step {step.position} failed: {exc.message}") from exc
        step = db.get(ResponseStepRun, step.id)  # type: ignore[assignment]
        step.status = "rolled_back"
        step.output = {**step.output, "rolled_back_to": previous}
        undone.append(step.position)
    execution = db.get(ResponseExecution, execution.id)  # type: ignore[assignment]
    execution.status = "rolled_back"
    execution.reason = f"{execution.reason}\nRolled back: {reason}".strip()
    _audit(db, principal, execution.organization_id, "response.rollback", "execution",
           execution.id, steps=undone, reason=reason)  # fmt: skip
    db.commit()
    return execution


def user_names(db: Session, org_id: uuid.UUID) -> dict[uuid.UUID, str]:
    return dict(
        db.execute(select(User.id, User.full_name).where(User.organization_id == org_id)).all()
    )


def waiting_counts(db: Session, org_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(
        select(ResponseExecution.status, func.count())
        .where(ResponseExecution.organization_id == org_id,
               ResponseExecution.status.in_(("awaiting_approval", "waiting_manual")))
        .group_by(ResponseExecution.status)
    ).all()  # fmt: skip
    counts = {"awaiting_approval": 0, "waiting_manual": 0}
    counts.update({status: n for status, n in rows})
    return counts


# ------------------------------------------------------------------ automatic triggers


def run_automatic(db: Session, now: datetime | None = None, limit: int = 50) -> int:
    """Start alert-triggered playbooks for new matching alerts (once per alert). Approval
    steps in those runs wait for an approver like any other run."""
    now = now or datetime.now(UTC)
    started = 0
    playbooks = db.scalars(
        select(ResponsePlaybook).where(
            ResponsePlaybook.trigger == "alert", ResponsePlaybook.is_enabled.is_(True)
        )
    ).all()
    for pb in playbooks:
        since = max(pb.created_at, now - AUTOMATIC_LOOKBACK)
        stmt = select(Alert).where(
            Alert.organization_id == pb.organization_id,
            Alert.created_at >= since,
            Alert.status != "suppressed",
            ~select(ResponseExecution.id)
            .where(ResponseExecution.playbook_id == pb.id,
                   ResponseExecution.target_id == Alert.id)
            .exists(),
        )  # fmt: skip
        if pb.trigger_rule_id:
            stmt = stmt.where(Alert.rule_id == pb.trigger_rule_id)
        if pb.trigger_min_severity:
            allowed = [s for s, r in SEVERITY_RANK.items()
                       if r >= SEVERITY_RANK[pb.trigger_min_severity]]  # fmt: skip
            stmt = stmt.where(Alert.severity.in_(allowed))
        for alert in db.scalars(stmt.order_by(Alert.created_at).limit(limit)).all():
            start(db, None, pb, "alert", alert.id, reason="Started automatically for a new alert",
                  mode="automatic")  # fmt: skip
            started += 1
    return started
