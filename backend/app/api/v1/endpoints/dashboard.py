from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_principal
from app.db.session import get_db
from app.schemas.dashboard import Overview
from app.services import dashboard as dashboard_service
from app.services.principal import Principal

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview", response_model=Overview)
def overview(
    range_id: Literal["24h", "7d", "30d"] = Query("24h", alias="range"),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> dict:
    """Security Overview. Each section is included only when you may read its data."""
    return dashboard_service.overview(db, principal, range_id)
