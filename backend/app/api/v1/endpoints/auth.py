from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import get_client, get_current_user, get_principal
from app.core.rate_limit import auth_rate_limit
from app.db.session import get_db
from app.models import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    MeResponse,
    MfaCodeRequest,
    MfaDisableRequest,
    MfaSetupResponse,
    RefreshRequest,
    TokenResponse,
)
from app.schemas.common import ErrorResponse
from app.services import auth as auth_service
from app.services.auth import ClientInfo
from app.services.principal import Principal

router = APIRouter(prefix="/auth", tags=["auth"])
_errors = {401: {"model": ErrorResponse}, 429: {"model": ErrorResponse}}


@router.post(
    "/login",
    response_model=TokenResponse,
    responses=_errors,
    dependencies=[Depends(auth_rate_limit)],
)
def login(
    body: LoginRequest, db: Session = Depends(get_db), client: ClientInfo = Depends(get_client)
) -> TokenResponse:
    """Authenticate with organization slug, email, password and (if enabled) a TOTP code."""
    pair = auth_service.login(
        db,
        organization_slug=body.organization,
        email=str(body.email),
        password=body.password,
        totp_code=body.totp_code,
        client=client,
    )
    return TokenResponse.model_validate(pair, from_attributes=True)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    responses=_errors,
    dependencies=[Depends(auth_rate_limit)],
)
def refresh(
    body: RefreshRequest, db: Session = Depends(get_db), client: ClientInfo = Depends(get_client)
) -> TokenResponse:
    """Exchange a refresh token for a new token pair. The old refresh token stops working."""
    pair = auth_service.refresh(db, refresh_token=body.refresh_token, client=client)
    return TokenResponse.model_validate(pair, from_attributes=True)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> None:
    auth_service.logout(db, principal)


@router.get("/me", response_model=MeResponse)
def me(user: User = Depends(get_current_user)) -> MeResponse:
    return MeResponse(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        full_name=user.full_name,
        mfa_enabled=user.mfa_enabled,
        roles=[r.name for r in user.roles],
        permissions=sorted(user.permission_codes),
    )


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> None:
    """Change your own password. All other sessions are revoked."""
    auth_service.change_password(db, user, body.current_password, body.new_password, principal)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def mfa_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Generate a TOTP secret. Shown once; confirm it with /mfa/enable."""
    secret, uri = auth_service.mfa_setup(db, user)
    return MfaSetupResponse(secret=secret, provisioning_uri=uri)


@router.post("/mfa/enable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_enable(
    body: MfaCodeRequest,
    user: User = Depends(get_current_user),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> None:
    auth_service.mfa_enable(db, user, body.code, principal)


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_disable(
    body: MfaDisableRequest,
    user: User = Depends(get_current_user),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> None:
    auth_service.mfa_disable(db, user, body.password, body.code, principal)
