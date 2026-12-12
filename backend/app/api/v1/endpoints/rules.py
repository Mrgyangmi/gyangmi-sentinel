import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import DetectionRule
from app.schemas.detection import (
    FIELD_TYPES,
    ExecutionOut,
    FieldInfo,
    RuleCreate,
    RuleOut,
    RuleTestRequest,
    RuleTestResult,
    RuleUpdate,
    RuleVersionOut,
)
from app.services.detection import rules as rule_service
from app.services.principal import Principal

router = APIRouter(prefix="/rules", tags=["detection rules"])


@router.get("", response_model=list[RuleOut])
def list_rules(
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list[DetectionRule]:
    return rule_service.list_rules(db, principal)


@router.get("/fields", response_model=list[FieldInfo])
def list_fields(_: Principal = Depends(require_permission("rules:read"))) -> list[FieldInfo]:
    """Event fields that rules can use (plus `labels.*` and `sentinel.*`)."""
    return [FieldInfo(field=f, type=t) for f, t in sorted(FIELD_TYPES.items())]


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: RuleCreate,
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    return rule_service.create_rule(db, principal, body)


@router.post("/test", response_model=RuleTestResult)
def test_rule(
    body: RuleTestRequest,
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> dict:
    """Run a rule definition over past events without creating alerts."""
    return rule_service.test_rule(db, principal, body)


@router.post("/seed-defaults")
def seed_defaults(
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Add any built-in rules this organization does not have yet."""
    return {"added": rule_service.seed_default_rules(db, principal.organization_id)}


@router.get("/{rule_id}", response_model=RuleOut)
def get_rule(
    rule_id: uuid.UUID,
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    return rule_service.get_rule(db, principal, rule_id)


@router.patch("/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    """Content changes create a new version; enabling/disabling does not."""
    return rule_service.update_rule(db, principal, rule_id, body)


@router.get("/{rule_id}/versions", response_model=list[RuleVersionOut])
def list_versions(
    rule_id: uuid.UUID,
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list:
    return rule_service.list_versions(db, principal, rule_id)


@router.post("/{rule_id}/versions/{version}/restore", response_model=RuleOut)
def restore_version(
    rule_id: uuid.UUID,
    version: int,
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    return rule_service.restore_version(db, principal, rule_id, version)


@router.get("/{rule_id}/executions", response_model=list[ExecutionOut])
def list_executions(
    rule_id: uuid.UUID,
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list:
    return rule_service.list_executions(db, principal, rule_id)
