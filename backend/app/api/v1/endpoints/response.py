import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.errors import forbidden
from app.db.session import get_db
from app.models import ResponseExecution, ResponsePlaybook, ResponseStepRun
from app.schemas.common import Page, PageParams
from app.schemas.response import (
    ActionInfo,
    Decision,
    ExecutionCreate,
    ExecutionDetail,
    ExecutionOut,
    ManualDone,
    PlaybookCreate,
    PlaybookOut,
    PlaybookUpdate,
)
from app.services import response as svc
from app.services.principal import Principal

router = APIRouter(prefix="/response", tags=["response"])

READ = "response:read"
REQUEST = "response:request"
APPROVE = "response:approve"


def _params(action: str, params: dict[str, Any]) -> dict[str, Any]:
    if action == "webhook" and "url" in params:
        return {**params, "url": svc.mask_url(params["url"])}
    return params


def _playbook(pb: ResponsePlaybook) -> dict[str, Any]:
    out = PlaybookOut.model_validate(pb).model_dump()
    out["steps"] = [{**s, "params": _params(s["action"], s["params"])} for s in pb.steps]
    return out


def _step(s: ResponseStepRun, names: dict[uuid.UUID, str]) -> dict[str, Any]:
    return {
        "id": s.id, "position": s.position, "action": s.action, "name": s.name,
        "params": _params(s.action, s.params), "requires_approval": s.requires_approval,
        "continue_on_error": s.continue_on_error, "status": s.status,
        "decided_by_name": names.get(s.decided_by) if s.decided_by else None,
        "decided_at": s.decided_at, "decision_reason": s.decision_reason,
        "completed_by_name": names.get(s.completed_by) if s.completed_by else None,
        "output": s.output, "reversible": bool(s.rollback), "error": s.error,
        "started_at": s.started_at, "finished_at": s.finished_at,
    }  # fmt: skip


def _execution(
    e: ResponseExecution, names: dict[uuid.UUID, str], waiting: str | None = None
) -> dict[str, Any]:
    return {
        **ExecutionOut.model_validate(e).model_dump(),
        "requested_by_name": names.get(e.requested_by) if e.requested_by else None,
        "waiting_step": waiting,
    }


def _detail(db: Session, principal: Principal, e: ResponseExecution) -> dict[str, Any]:
    names = svc.user_names(db, e.organization_id)
    runs = svc.steps(db, e.id)
    waiting = next((s.name for s in runs if s.status in ("awaiting_approval", "manual_pending")),
                   None)  # fmt: skip
    return {
        **_execution(e, names, waiting),
        "steps": [_step(s, names) for s in runs],
        "can_approve": svc.can_decide(principal, e),
    }


@router.get("/actions", response_model=list[ActionInfo])
def actions(_: Principal = Depends(require_permission(READ))) -> list[dict[str, Any]]:
    """What each step type does. Sentinel never isolates hosts, blocks addresses or disables
    accounts itself; such work is a manual task performed by a person after approval."""
    return [{"action": k, **v} for k, v in svc.ACTIONS.items()]


@router.get("/playbooks", response_model=list[PlaybookOut])
def list_playbooks(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    return [_playbook(pb) for pb in svc.list_playbooks(db, principal)]


@router.post("/playbooks", response_model=PlaybookOut, status_code=status.HTTP_201_CREATED)
def create_playbook(
    body: PlaybookCreate,
    principal: Principal = Depends(require_permission(READ, APPROVE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Playbooks define what runs automatically, so only approvers (admins) manage them."""
    return _playbook(svc.create_playbook(db, principal, body))


@router.get("/playbooks/{playbook_id}", response_model=PlaybookOut)
def get_playbook(
    playbook_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _playbook(svc.get_playbook(db, principal, playbook_id))


@router.patch("/playbooks/{playbook_id}", response_model=PlaybookOut)
def update_playbook(
    playbook_id: uuid.UUID,
    body: PlaybookUpdate,
    principal: Principal = Depends(require_permission(READ, APPROVE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _playbook(svc.update_playbook(db, principal, playbook_id, body))


@router.delete("/playbooks/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_playbook(
    playbook_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ, APPROVE)),
    db: Session = Depends(get_db),
) -> Response:
    svc.delete_playbook(db, principal, playbook_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/stats")
def stats(
    principal: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> dict[str, int]:
    return svc.waiting_counts(db, principal.organization_id)


@router.get("/executions", response_model=Page[ExecutionOut])
def list_executions(
    status_: list[str] | None = Query(default=None, alias="status"),
    target_id: uuid.UUID | None = None,
    paging: PageParams = Depends(),
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items, total = svc.list_executions(
        db, principal, status=list(status_ or []), target_id=target_id,
        offset=paging.offset, limit=paging.page_size,
    )  # fmt: skip
    names = svc.user_names(db, principal.organization_id)
    return {"items": [_execution(e, names) for e in items], "total": total,
            "page": paging.page, "page_size": paging.page_size}  # fmt: skip


@router.post("/executions", response_model=ExecutionDetail, status_code=status.HTTP_201_CREATED)
def start_execution(
    body: ExecutionCreate,
    principal: Principal = Depends(require_permission(READ, REQUEST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Run a playbook on an alert or incident. Steps that need approval wait for another
    person with `response:approve`."""
    needed = "alerts:write" if body.target_type == "alert" else "incidents:write"
    if not principal.has(needed):
        raise forbidden(f"Missing permission: {needed}")
    playbook = svc.get_playbook(db, principal, body.playbook_id)
    execution = svc.start(db, principal, playbook, body.target_type, body.target_id, body.reason)
    return _detail(db, principal, svc.get_execution(db, principal, execution.id))


@router.get("/executions/{execution_id}", response_model=ExecutionDetail)
def get_execution(
    execution_id: uuid.UUID,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _detail(db, principal, svc.get_execution(db, principal, execution_id))


@router.post("/executions/{execution_id}/approve", response_model=ExecutionDetail)
def approve(
    execution_id: uuid.UUID,
    body: Decision,
    principal: Principal = Depends(require_permission(READ, APPROVE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    e = svc.decide(db, principal, execution_id, True, body.reason)
    return _detail(db, principal, svc.get_execution(db, principal, e.id))


@router.post("/executions/{execution_id}/reject", response_model=ExecutionDetail)
def reject(
    execution_id: uuid.UUID,
    body: Decision,
    principal: Principal = Depends(require_permission(READ, APPROVE)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    e = svc.decide(db, principal, execution_id, False, body.reason)
    return _detail(db, principal, svc.get_execution(db, principal, e.id))


@router.post("/executions/{execution_id}/steps/{position}/complete", response_model=ExecutionDetail)
def complete_manual(
    execution_id: uuid.UUID,
    position: int,
    body: ManualDone,
    principal: Principal = Depends(require_permission(READ, REQUEST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record that a person performed a manual task (Sentinel did not perform it)."""
    e = svc.complete_manual(db, principal, execution_id, position, body.note)
    return _detail(db, principal, svc.get_execution(db, principal, e.id))


@router.post("/executions/{execution_id}/cancel", response_model=ExecutionDetail)
def cancel(
    execution_id: uuid.UUID,
    body: Decision,
    principal: Principal = Depends(require_permission(READ, REQUEST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    e = svc.cancel(db, principal, execution_id, body.reason)
    return _detail(db, principal, svc.get_execution(db, principal, e.id))


@router.post("/executions/{execution_id}/rollback", response_model=ExecutionDetail)
def rollback(
    execution_id: uuid.UUID,
    body: Decision,
    principal: Principal = Depends(require_permission(READ, REQUEST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    e = svc.rollback(db, principal, execution_id, body.reason)
    return _detail(db, principal, svc.get_execution(db, principal, e.id))
