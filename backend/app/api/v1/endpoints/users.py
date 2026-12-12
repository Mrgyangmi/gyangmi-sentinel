import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.db.session import get_db
from app.models import Role, User
from app.schemas.common import Page, PageParams
from app.schemas.users import (
    LoginHistoryOut,
    RoleOut,
    SessionOut,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.services import users as user_service
from app.services.principal import Principal

router = APIRouter(tags=["users"])


def user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        roles=[r.name for r in user.roles],
        last_login_at=user.last_login_at,
        locked_until=user.locked_until,
        created_at=user.created_at,
    )


def role_out(role: Role) -> RoleOut:
    return RoleOut(
        id=role.id,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        permissions=[p.code for p in role.permissions],
    )


@router.get("/users", response_model=Page[UserOut])
def list_users(
    params: PageParams = Depends(),
    search: str | None = Query(default=None, max_length=100),
    is_active: bool | None = None,
    role: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> Page[UserOut]:
    users, total = user_service.list_users(db, principal, params, search, is_active, role)
    return Page(
        items=[user_out(u) for u in users], total=total, page=params.page,
        page_size=params.page_size,
    )  # fmt: skip


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserOut:
    return user_out(user_service.create_user(db, principal, body))


@router.get("/users/login-history", response_model=Page[LoginHistoryOut])
def login_history(
    params: PageParams = Depends(),
    user_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> Page[LoginHistoryOut]:
    rows, total = user_service.login_history(db, principal, params, user_id)
    return Page(
        items=[LoginHistoryOut.model_validate(r) for r in rows], total=total,
        page=params.page, page_size=params.page_size,
    )  # fmt: skip


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(
    user_id: uuid.UUID,
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> UserOut:
    return user_out(user_service.get_user(db, principal, user_id))


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserOut:
    """Update name, roles or active state. Deactivation and role changes revoke sessions."""
    return user_out(user_service.update_user(db, principal, user_id, body))


@router.post("/users/{user_id}/unlock", response_model=UserOut)
def unlock_user(
    user_id: uuid.UUID,
    principal: Principal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserOut:
    return user_out(user_service.unlock_user(db, principal, user_id))


@router.get("/users/{user_id}/sessions", response_model=list[SessionOut])
def list_sessions(
    user_id: uuid.UUID,
    principal: Principal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[SessionOut]:
    return [
        SessionOut.model_validate(s) for s in user_service.list_sessions(db, principal, user_id)
    ]


@router.delete("/users/{user_id}/sessions", status_code=status.HTTP_204_NO_CONTENT)
def revoke_sessions(
    user_id: uuid.UUID,
    principal: Principal = Depends(require_permission("sessions:revoke")),
    db: Session = Depends(get_db),
) -> None:
    """Revoke every active session of the user (access revocation)."""
    user_service.revoke_sessions(db, principal, user_id)


@router.get("/roles", response_model=list[RoleOut])
def list_roles(
    principal: Principal = Depends(require_permission("roles:read")),
    db: Session = Depends(get_db),
) -> list[RoleOut]:
    return [role_out(r) for r in user_service.list_roles(db, principal)]
