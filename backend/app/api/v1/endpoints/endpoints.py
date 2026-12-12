import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_client, require_permission
from app.core.errors import AppError
from app.core.rate_limit import limiter
from app.db.session import get_db
from app.models import EnrollmentToken
from app.models.endpoints import Endpoint
from app.schemas.endpoints import (
    AgentEvents,
    EndpointOut,
    EndpointRevoke,
    EndpointSummary,
    EndpointUpdate,
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    PolicyOut,
    PolicyUpdate,
    TokenCreate,
    TokenCreated,
    TokenOut,
)
from app.schemas.events import IngestFailureOut, IngestResponse
from app.services import endpoints as svc
from app.services.auth import ClientInfo
from app.services.principal import Principal

agents = APIRouter(prefix="/agents", tags=["agents"])
router = APIRouter(prefix="/endpoints", tags=["endpoints"])

ENROLL_PER_MINUTE = 20
AGENT_EVENTS_PER_MINUTE = 600
AGENT_MAX_EVENTS = 1000


def _limit(key: str, limit: int) -> None:
    retry_after = limiter.hit(key, limit, 60)
    if retry_after is not None:
        raise AppError(429, "rate_limited", "Too many requests", {"Retry-After": str(retry_after)})


def _endpoint_out(e: Endpoint) -> dict[str, Any]:
    data = {c: getattr(e, c) for c in EndpointOut.model_fields if c != "state"}
    data["state"] = svc.endpoint_state(e)
    return data


def _token_out(t: EnrollmentToken) -> dict[str, Any]:
    data = {c: getattr(t, c) for c in TokenOut.model_fields if c != "state"}
    data["state"] = svc.token_state(t)
    return data


def _policy_out(p: Any) -> dict[str, Any]:
    return {**svc.policy_for_agent(p), "offline_after_seconds": p.offline_after_seconds,
            "updated_at": p.updated_at}  # fmt: skip


# ------------------------------------------------------------------------------ agent API


@agents.post("/enroll", response_model=EnrollResponse, status_code=status.HTTP_201_CREATED)
def enroll(
    body: EnrollRequest, client: ClientInfo = Depends(get_client), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Enroll an agent with a one-time enrollment token. Returns the agent key once."""
    _limit(f"agent-enroll:{client.ip_address}", ENROLL_PER_MINUTE)
    endpoint, key, policy = svc.enroll(
        db, body.token, body.inventory.model_dump(), body.hostname, client.ip_address
    )
    return {"endpoint_id": endpoint.id, "agent_key": key, "policy": svc.policy_for_agent(policy)}


@agents.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    body: HeartbeatRequest,
    x_sentinel_agent_key: str | None = Header(default=None),
    client: ClientInfo = Depends(get_client),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Report that the agent is alive, with inventory and resource metrics."""
    endpoint = svc.authenticate_agent(db, x_sentinel_agent_key)
    _limit(f"agent-heartbeat:{endpoint.id}", 120)
    policy = svc.heartbeat(
        db, endpoint, body.inventory.model_dump(exclude_none=True),
        body.metrics.model_dump(exclude_none=True), body.dropped_events, client.ip_address,
    )  # fmt: skip
    return {"server_time": datetime.now(UTC), "policy": svc.policy_for_agent(policy)}


@agents.post("/events", response_model=IngestResponse, status_code=status.HTTP_202_ACCEPTED)
def agent_events(
    body: AgentEvents,
    x_sentinel_agent_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Submit log lines, file-integrity changes and process metadata collected by the agent."""
    endpoint = svc.authenticate_agent(db, x_sentinel_agent_key)
    _limit(f"agent-events:{endpoint.id}", AGENT_EVENTS_PER_MINUTE)
    if len(body.events) > AGENT_MAX_EVENTS:
        raise AppError(413, "batch_too_large", f"At most {AGENT_MAX_EVENTS} events per request")
    result = svc.submit_events(db, endpoint, body.events)
    return IngestResponse(
        batch_id=result.batch_id,
        status=result.status,
        received=result.received,
        accepted=result.accepted,
        duplicates=result.duplicates,
        failed=len(result.failures),
        failures=[
            IngestFailureOut(position=f.position, reason=f.reason, detail=f.detail)
            for f in result.failures[:100]
        ],  # fmt: skip
    )


# ------------------------------------------------------------------------------ admin API


@router.get("", response_model=list[EndpointOut])
def list_endpoints(
    state: Literal["online", "offline", "revoked"] | None = None,
    q: str | None = Query(default=None, max_length=255),
    principal: Principal = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return [_endpoint_out(e) for e in svc.list_endpoints(db, principal, state, q)]


@router.get("/summary", response_model=EndpointSummary)
def summary(
    principal: Principal = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return svc.endpoint_counts(db, principal.organization_id)


@router.get("/enrollment-tokens", response_model=list[TokenOut])
def list_tokens(
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return [_token_out(t) for t in svc.list_tokens(db, principal)]


@router.post("/enrollment-tokens", response_model=TokenCreated, status_code=201)
def create_token(
    body: TokenCreate,
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Create an enrollment token. The token is shown once; only its hash is stored."""
    token, value = svc.create_token(db, principal, body.name, body.expires_in_hours, body.max_uses)
    return {**_token_out(token), "token": value}


@router.delete("/enrollment-tokens/{token_id}", response_model=TokenOut)
def revoke_token(
    token_id: uuid.UUID,
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _token_out(svc.revoke_token(db, principal, token_id))


@router.get("/policy", response_model=PolicyOut)
def get_policy(
    principal: Principal = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = svc.get_policy(db, principal.organization_id)
    db.commit()
    return _policy_out(policy)


@router.put("/policy", response_model=PolicyOut)
def update_policy(
    body: PolicyUpdate,
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Change what agents collect. Agents pick up the new version at their next heartbeat."""
    changes = body.model_dump(exclude_unset=True)
    if body.log_files is not None:
        changes["log_files"] = [f.model_dump() for f in body.log_files]
    return _policy_out(svc.update_policy(db, principal, changes))


@router.get("/{endpoint_id}", response_model=EndpointOut)
def get_endpoint(
    endpoint_id: uuid.UUID,
    principal: Principal = Depends(require_permission("endpoints:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _endpoint_out(svc.get_endpoint(db, principal, endpoint_id))


@router.patch("/{endpoint_id}", response_model=EndpointOut)
def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointUpdate,
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    return _endpoint_out(svc.update_endpoint(db, principal, endpoint_id, changes))


@router.post("/{endpoint_id}/revoke", response_model=EndpointOut)
def revoke_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointRevoke,
    principal: Principal = Depends(require_permission("endpoints:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Invalidate the endpoint's agent key on the server. Nothing is changed on the endpoint."""
    return _endpoint_out(svc.revoke_endpoint(db, principal, endpoint_id, body.reason))
