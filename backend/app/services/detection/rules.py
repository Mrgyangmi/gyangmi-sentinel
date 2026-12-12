"""Detection rule management: create, version, enable/disable, test, seed built-ins."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from elasticsearch import ApiError, TransportError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError, bad_request, conflict, not_found
from app.core.search import index_pattern
from app.models import (
    DetectionExecution,
    DetectionRule,
    DetectionRuleVersion,
    Organization,
    RuleTechnique,
)
from app.schemas.detection import RuleCreate, RuleTestRequest, RuleUpdate, parse_definition
from app.services import audit
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.engine import Scope, load_indicators, scan
from app.services.principal import Principal


def get_rule(db: Session, principal: Principal, rule_id: uuid.UUID) -> DetectionRule:
    rule = db.scalar(
        select(DetectionRule).where(
            DetectionRule.id == rule_id,
            DetectionRule.organization_id == principal.organization_id,
        )
    )
    if rule is None:
        raise not_found("Detection rule")
    return rule


def list_rules(db: Session, principal: Principal) -> list[DetectionRule]:
    return list(
        db.scalars(
            select(DetectionRule)
            .where(DetectionRule.organization_id == principal.organization_id)
            .order_by(DetectionRule.name)
        ).all()
    )


def _name_taken(db: Session, org_id: uuid.UUID, name: str, exclude: uuid.UUID | None) -> bool:
    q = select(DetectionRule.id).where(
        DetectionRule.organization_id == org_id, func.lower(DetectionRule.name) == name.lower()
    )
    if exclude:
        q = q.where(DetectionRule.id != exclude)
    return db.scalar(q) is not None


def _snapshot(rule: DetectionRule, note: str, user_id: uuid.UUID | None) -> DetectionRuleVersion:
    return DetectionRuleVersion(
        rule_id=rule.id,
        version=rule.current_version,
        name=rule.name,
        description=rule.description,
        severity=rule.severity,
        risk_score=rule.risk_score,
        definition=rule.definition,
        change_note=note,
        created_by=user_id,
    )


def _new_rule(org_id: uuid.UUID, data: dict[str, Any], user_id: uuid.UUID | None) -> DetectionRule:
    definition = parse_definition(data["definition"])
    return DetectionRule(
        id=uuid.uuid4(),
        organization_id=org_id,
        name=data["name"],
        description=data.get("description", ""),
        rule_type=definition.type,
        severity=data["severity"],
        risk_score=data.get("risk_score", 50),
        definition=definition.model_dump(mode="json", exclude_none=True),
        is_enabled=data.get("is_enabled", True),
        current_version=1,
        builtin_key=data.get("builtin_key"),
        created_by=user_id,
    )


def create_rule(db: Session, principal: Principal, body: RuleCreate) -> DetectionRule:
    if _name_taken(db, principal.organization_id, body.name, None):
        raise conflict("A rule with this name already exists")
    rule = _new_rule(principal.organization_id, body.model_dump(mode="json"), principal.user_id)
    db.add(rule)
    db.flush()
    db.add(_snapshot(rule, body.change_note, principal.user_id))
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="rule.create",
        target_type="detection_rule",
        target_id=rule.id,
        details={"name": rule.name, "type": rule.rule_type},
        ip_address=principal.ip_address,
    )
    db.commit()
    return rule


CONTENT_FIELDS = ("name", "description", "severity", "risk_score", "definition")


def update_rule(
    db: Session, principal: Principal, rule_id: uuid.UUID, body: RuleUpdate
) -> DetectionRule:
    rule = get_rule(db, principal, rule_id)
    changes = body.model_dump(mode="json", exclude_none=True, exclude={"change_note"})
    if "name" in changes and _name_taken(db, principal.organization_id, changes["name"], rule.id):
        raise conflict("A rule with this name already exists")
    if "definition" in changes:
        changes["definition"] = parse_definition(changes["definition"]).model_dump(
            mode="json", exclude_none=True
        )
    content = {k: v for k, v in changes.items() if k in CONTENT_FIELDS and getattr(rule, k) != v}
    if content:
        for k, v in content.items():
            setattr(rule, k, v)
        if "definition" in content:
            rule.rule_type = content["definition"]["type"]
        rule.current_version += 1
        db.add(_snapshot(rule, body.change_note or "Updated", principal.user_id))
    if "is_enabled" in changes and changes["is_enabled"] != rule.is_enabled:
        rule.is_enabled = changes["is_enabled"]
        if rule.is_enabled:
            # Re-enabled rules start from now; they do not re-scan the paused period.
            rule.last_checkpoint = datetime.now(UTC)
        content["is_enabled"] = rule.is_enabled
    if content:
        audit.record(
            db,
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            action="rule.update",
            target_type="detection_rule",
            target_id=rule.id,
            details={"fields": sorted(content), "version": rule.current_version},
            ip_address=principal.ip_address,
        )
    db.commit()
    return rule


def list_versions(db: Session, principal: Principal, rule_id: uuid.UUID) -> list[Any]:
    rule = get_rule(db, principal, rule_id)
    return list(
        db.scalars(
            select(DetectionRuleVersion)
            .where(DetectionRuleVersion.rule_id == rule.id)
            .order_by(DetectionRuleVersion.version.desc())
        ).all()
    )


def restore_version(
    db: Session, principal: Principal, rule_id: uuid.UUID, version: int
) -> DetectionRule:
    rule = get_rule(db, principal, rule_id)
    old = db.scalar(
        select(DetectionRuleVersion).where(
            DetectionRuleVersion.rule_id == rule.id, DetectionRuleVersion.version == version
        )
    )
    if old is None:
        raise not_found("Rule version")
    body = RuleUpdate(
        name=old.name,
        description=old.description,
        severity=old.severity,  # type: ignore[arg-type]
        risk_score=old.risk_score,
        definition=parse_definition(old.definition),
        change_note=f"Restored version {version}",
    )
    return update_rule(db, principal, rule_id, body)


def list_executions(
    db: Session, principal: Principal, rule_id: uuid.UUID, limit: int = 50
) -> list[DetectionExecution]:
    rule = get_rule(db, principal, rule_id)
    return list(
        db.scalars(
            select(DetectionExecution)
            .where(DetectionExecution.rule_id == rule.id)
            .order_by(DetectionExecution.started_at.desc())
            .limit(limit)
        ).all()
    )


def test_rule(db: Session, principal: Principal, body: RuleTestRequest) -> dict[str, Any]:
    """Dry run over a time range of event timestamps. Nothing is stored."""
    end = body.end or datetime.now(UTC)
    start = body.start or end - timedelta(hours=24)
    if start >= end:
        raise bad_request("start must be before end")
    if end - start > timedelta(days=31):
        raise bad_request("The test range can be at most 31 days")
    org = db.get(Organization, principal.organization_id)
    if org is None:
        raise not_found("Organization")
    scope = Scope(
        organization_id=str(org.id),
        index=index_pattern(org.slug),
        new_field="@timestamp",
        new_start=start,
        new_end=end,
    )
    try:
        load_indicators(db, body.definition, scope, datetime.now(UTC))
        result = scan(body.definition, scope)
    except ApiError as exc:
        raise bad_request(f"The rule could not be run: {exc.message}", "invalid_rule") from exc
    except TransportError as exc:
        raise AppError(
            503, "search_unavailable", "Event search is temporarily unavailable"
        ) from exc
    return {
        "start": start,
        "end": end,
        "events_scanned": result.events_scanned,
        "matches": [m.__dict__ for m in result.matches[:50]],
        "truncated": result.truncated or len(result.matches) > 50,
    }


def seed_default_rules(
    db: Session, organization_id: uuid.UUID, only: set[str] | None = None
) -> int:
    """Insert built-in rules that the organization does not have yet. Returns how many.

    ``only`` limits seeding to these built-in keys (used by the worker for rules added in a
    newer version)."""
    existing = set(
        db.scalars(
            select(DetectionRule.builtin_key).where(
                DetectionRule.organization_id == organization_id,
                DetectionRule.builtin_key.is_not(None),
            )
        ).all()
    )
    names = {
        n.lower()
        for n in db.scalars(
            select(DetectionRule.name).where(DetectionRule.organization_id == organization_id)
        ).all()
    }
    added = 0
    added_keys: list[str] = []
    for data in DEFAULT_RULES:
        if only is not None and data["builtin_key"] not in only:
            continue
        if data["builtin_key"] in existing or data["name"].lower() in names:
            continue
        added_keys.append(data["builtin_key"])
        rule = _new_rule(organization_id, data, None)
        db.add(rule)
        db.flush()
        db.add(_snapshot(rule, "Built-in rule", None))
        for technique in data.get("attack", []):
            db.add(RuleTechnique(organization_id=organization_id, rule_id=rule.id,
                                 technique_id=technique, source="builtin"))  # fmt: skip
        added += 1
    if added or only:
        # With ``only`` the keys are recorded as offered even if nothing was added (for example
        # because a rule with the same name exists), so the worker does not retry every cycle.
        audit.record(
            db,
            organization_id=organization_id,
            action="rule.seed_defaults",
            target_type="detection_rule",
            details={"added": added, "keys": sorted(only) if only else added_keys},
        )
    db.commit()
    return added
