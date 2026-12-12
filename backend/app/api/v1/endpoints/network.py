from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.schemas.network import NetworkOverview
from app.services import network as network_service
from app.services.principal import Principal

router = APIRouter(prefix="/network", tags=["network"])


@router.get("/overview", response_model=NetworkOverview)
def overview(
    range_id: Literal["1h", "24h", "7d", "30d"] = Query("24h", alias="range"),
    principal: Principal = Depends(require_permission("network:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Traffic, protocols, top talkers, DNS and IDS alerts from firewall, Zeek and Suricata
    events. Metadata only: no packet contents are collected."""
    return network_service.overview(db, principal, range_id)
