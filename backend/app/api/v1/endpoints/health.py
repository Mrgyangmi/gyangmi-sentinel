from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import __version__
from app.core.config import get_settings
from app.core.rate_limit import redis_client
from app.core.search import get_es
from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    """Liveness: the process is running."""
    return {"status": "ok", "version": __version__}


@router.get("/ready")
def ready(db: Session = Depends(get_db)) -> JSONResponse:
    """Readiness: dependencies are reachable."""
    checks: dict[str, str] = {}
    try:
        db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001 - report, do not crash
        checks["database"] = "unavailable"
    try:
        checks["elasticsearch"] = "ok" if get_es().ping() else "unavailable"
    except Exception:  # noqa: BLE001
        checks["elasticsearch"] = "unavailable"
    if get_settings().redis_url:
        try:
            client = redis_client()
            checks["redis"] = "ok" if client is not None and client.ping() else "unavailable"
        except Exception:  # noqa: BLE001
            checks["redis"] = "unavailable"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"status": "ready" if ok else "not_ready", "checks": checks},
    )
