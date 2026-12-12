"""Shared FastAPI dependencies: database session, authentication, authorization."""

from collections.abc import Callable

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core import security
from app.core.errors import forbidden, unauthorized
from app.core.rate_limit import client_ip
from app.db.session import get_db
from app.models import User, UserSession
from app.services.auth import ClientInfo
from app.services.principal import Principal

bearer = HTTPBearer(auto_error=False)


def get_client(request: Request) -> ClientInfo:
    return ClientInfo(client_ip(request), request.headers.get("user-agent"))


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized()
    try:
        claims = security.decode_access_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        raise unauthorized("Invalid or expired token") from exc

    session = db.get(UserSession, claims.session_id)
    if (
        session is None
        or session.revoked_at is not None
        or session.user_id != claims.user_id
        or session.expires_at <= security.utcnow()
    ):
        raise unauthorized("Session is no longer valid")
    user = db.get(User, claims.user_id)
    if user is None or not user.is_active or user.organization_id != claims.organization_id:
        raise unauthorized("Account is not active")
    request.state.principal = Principal(
        user_id=user.id,
        organization_id=user.organization_id,
        session_id=session.id,
        email=user.email,
        permissions=frozenset(user.permission_codes),
        ip_address=client_ip(request),
    )
    return user


def get_principal(request: Request, _: User = Depends(get_current_user)) -> Principal:
    return request.state.principal


def require_permission(*codes: str) -> Callable[..., Principal]:
    """Dependency factory: the caller must hold every listed permission."""

    def checker(principal: Principal = Depends(get_principal)) -> Principal:
        missing = [c for c in codes if not principal.has(c)]
        if missing:
            raise forbidden(f"Missing permission: {', '.join(missing)}")
        return principal

    return checker
