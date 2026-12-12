from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import AttackTechnique, DetectionRule, RuleTechnique
from app.schemas.attack import AttackStatus, TacticOut, TechniqueDetail, TechniqueOut
from app.schemas.common import Page, PageParams
from app.services import attack as svc
from app.services.principal import Principal

router = APIRouter(prefix="/mitre", tags=["mitre-attack"])
READ = "mitre:read"


@router.get("/status", response_model=AttackStatus)
def status(
    _: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Which ATT&CK release is loaded, from where, and its SHA-256."""
    current = svc.current_version(db)
    return {
        "loaded": current is not None,
        "current": current,
        "history": svc.history(db),
        "platforms": svc.platforms(db, current) if current else [],
        "import_command": "python -m app.cli attack-import",
    }


@router.get("/tactics", response_model=list[TacticOut])
def tactics(
    _: Principal = Depends(require_permission(READ)), db: Session = Depends(get_db)
) -> list[Any]:
    return svc.tactics(db, svc.require_version(db))


@router.get("/techniques", response_model=Page[TechniqueOut])
def techniques(
    q: str | None = Query(default=None, max_length=100),
    tactic: str | None = Query(default=None, max_length=64),
    platform: str | None = Query(default=None, max_length=64),
    subtechniques: bool = True,
    paging: PageParams = Depends(),
    _: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items, total = svc.list_techniques(
        db, svc.require_version(db), q=q, tactic=tactic, platform=platform,
        subtechniques=subtechniques, offset=paging.offset, limit=paging.page_size,
    )  # fmt: skip
    return {"items": items, "total": total, "page": paging.page, "page_size": paging.page_size}


@router.get("/techniques/{technique_id}", response_model=TechniqueDetail)
def technique(
    technique_id: str,
    principal: Principal = Depends(require_permission(READ)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    version = svc.require_version(db)
    t = svc.get_technique(db, version, technique_id)
    subs = db.scalars(
        select(AttackTechnique)
        .where(AttackTechnique.version_id == version.id, AttackTechnique.parent_id == t.external_id,
               AttackTechnique.revoked.is_(False), AttackTechnique.deprecated.is_(False))
        .order_by(AttackTechnique.external_id)
    ).all()  # fmt: skip
    rules = db.execute(
        select(DetectionRule.id, DetectionRule.name, DetectionRule.is_enabled)
        .join(RuleTechnique, RuleTechnique.rule_id == DetectionRule.id)
        .where(RuleTechnique.organization_id == principal.organization_id,
               RuleTechnique.technique_id == t.external_id)
        .order_by(DetectionRule.name)
    ).all()  # fmt: skip
    alerts = svc.alert_counts(db, principal.organization_id, datetime.now(UTC) - svc.ALERT_WINDOW)
    data = {k: getattr(t, k) for k in TechniqueDetail.model_fields if hasattr(t, k)}
    data.update(
        subtechniques=list(subs),
        rules=[{"id": str(r.id), "name": r.name, "is_enabled": r.is_enabled} for r in rules],
        alerts_30d=alerts.get(t.external_id, 0),
    )
    return data


@router.get("/coverage")
def coverage(
    platform: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_permission(READ, "rules:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Per tactic: which techniques enabled rules are designed to detect."""
    return svc.coverage(db, principal, platform)


@router.get("/gaps")
def gaps(
    platform: str | None = Query(default=None, max_length=64),
    tactic: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_permission(READ, "rules:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Techniques (for the platform) that no enabled rule is designed to detect."""
    return svc.gaps(db, principal, platform, tactic)


@router.get("/navigator-layer")
def navigator_layer(
    platform: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_permission(READ, "rules:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Coverage as a layer file for the MITRE ATT&CK Navigator."""
    return svc.navigator_layer(db, principal, platform)
