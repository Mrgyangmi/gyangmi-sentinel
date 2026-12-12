import uuid
from typing import Any

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import DetectionRule
from app.schemas.attack import TechniqueIds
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
from app.services import attack as attack_service
from app.services.detection import rules as rule_service
from app.services.principal import Principal

router = APIRouter(prefix="/rules", tags=["detection rules"])


def _out(db: Session, rules: list[DetectionRule]) -> list[dict[str, Any]]:
    """Rules with the ATT&CK technique IDs they are mapped to."""
    mapped = attack_service.rule_techniques(db, [r.id for r in rules])
    return [
        {**RuleOut.model_validate(r).model_dump(), "attack_techniques": mapped.get(r.id, [])}
        for r in rules
    ]


def _one(db: Session, rule: DetectionRule) -> dict[str, Any]:
    return _out(db, [rule])[0]


@router.get("", response_model=list[RuleOut])
def list_rules(
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return _out(db, rule_service.list_rules(db, principal))


@router.get("/fields", response_model=list[FieldInfo])
def list_fields(_: Principal = Depends(require_permission("rules:read"))) -> list[FieldInfo]:
    """Event fields that rules can use (plus `labels.*` and `sentinel.*`)."""
    return [FieldInfo(field=f, type=t) for f, t in sorted(FIELD_TYPES.items())]


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: RuleCreate,
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _one(db, rule_service.create_rule(db, principal, body))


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
) -> dict[str, Any]:
    return _one(db, rule_service.get_rule(db, principal, rule_id))


@router.patch("/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    principal: Principal = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Content changes create a new version; enabling/disabling does not."""
    return _one(db, rule_service.update_rule(db, principal, rule_id, body))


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
) -> dict[str, Any]:
    return _one(db, rule_service.restore_version(db, principal, rule_id, version))


@router.get("/{rule_id}/executions", response_model=list[ExecutionOut])
def list_executions(
    rule_id: uuid.UUID,
    principal: Principal = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list:
    return rule_service.list_executions(db, principal, rule_id)


@router.get("/{rule_id}/attack")
def get_rule_attack(
    rule_id: uuid.UUID,
    principal: Principal = Depends(require_permission("rules:read", "mitre:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """ATT&CK techniques the rule is designed to detect, with names."""
    rule = rule_service.get_rule(db, principal, rule_id)
    ids = attack_service.rule_techniques(db, [rule.id])[rule.id]
    info = attack_service.names(db, set(ids))
    return [{"id": i, **info.get(i, {"name": None})} for i in ids]


@router.put("/{rule_id}/attack")
def set_rule_attack(
    rule_id: uuid.UUID,
    body: TechniqueIds,
    principal: Principal = Depends(require_permission("rules:read", "mitre:write")),
    db: Session = Depends(get_db),
) -> dict[str, list[str]]:
    """Replace the rule's ATT&CK mapping. A mapping describes what the rule looks for; it is
    not evidence that a technique was used."""
    return {
        "attack_techniques": attack_service.set_rule_techniques(
            db, principal, rule_id, body.technique_ids
        )
    }
