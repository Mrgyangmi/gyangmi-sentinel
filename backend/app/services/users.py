"""Module 09 — user and role management. Every query is scoped by organization."""

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core import security
from app.core.errors import bad_request, conflict, not_found
from app.models import LoginHistory, Role, User, UserSession
from app.schemas.common import PageParams
from app.schemas.users import UserCreate, UserUpdate
from app.services import audit
from app.services.auth import revoke_all_sessions
from app.services.principal import Principal


def get_user(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    user = db.scalar(
        select(User).where(User.id == user_id, User.organization_id == principal.organization_id)
    )
    if user is None:
        raise not_found("User")
    return user


def list_users(
    db: Session,
    principal: Principal,
    params: PageParams,
    search: str | None = None,
    is_active: bool | None = None,
    role: str | None = None,
) -> tuple[list[User], int]:
    stmt = select(User).where(User.organization_id == principal.organization_id)
    if search:
        pattern = f"%{search.lower()}%"
        stmt = stmt.where(or_(func.lower(User.email).like(pattern), User.full_name.ilike(pattern)))
    if is_active is not None:
        stmt = stmt.where(User.is_active.is_(is_active))
    if role:
        stmt = stmt.where(User.roles.any(Role.name == role))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    users = db.scalars(
        stmt.order_by(User.created_at.desc(), User.id).offset(params.offset).limit(params.page_size)
    ).all()
    return list(users), total


def list_roles(db: Session, principal: Principal) -> list[Role]:
    return list(
        db.scalars(
            select(Role)
            .where(Role.organization_id == principal.organization_id)
            .order_by(Role.name)
        ).all()
    )


def _resolve_roles(db: Session, organization_id: uuid.UUID, names: list[str]) -> list[Role]:
    unique = sorted(set(names))
    roles = db.scalars(
        select(Role).where(Role.organization_id == organization_id, Role.name.in_(unique))
    ).all()
    missing = set(unique) - {r.name for r in roles}
    if missing:
        raise bad_request(f"Unknown role(s): {', '.join(sorted(missing))}", "unknown_role")
    return list(roles)


def _admin_count(db: Session, organization_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count(User.id)).where(
                User.organization_id == organization_id,
                User.is_active.is_(True),
                User.roles.any(Role.name == "admin"),
            )
        )
        or 0
    )


def create_user(db: Session, principal: Principal, data: UserCreate) -> User:
    email = data.email.lower()
    errors = security.password_policy_errors(data.password, email)
    if errors:
        raise bad_request("Password " + "; ".join(errors), "weak_password")
    exists = db.scalar(
        select(User.id).where(
            User.organization_id == principal.organization_id, User.email == email
        )
    )
    if exists:
        raise conflict("A user with this email already exists")
    user = User(
        organization_id=principal.organization_id,
        email=email,
        full_name=data.full_name,
        password_hash=security.hash_password(data.password),
        roles=_resolve_roles(db, principal.organization_id, data.roles),
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="user.create",
        target_type="user",
        target_id=user.id,
        details={"email": email, "roles": sorted(data.roles)},
        ip_address=principal.ip_address,
    )
    db.commit()
    return user


def update_user(db: Session, principal: Principal, user_id: uuid.UUID, data: UserUpdate) -> User:
    user = get_user(db, principal, user_id)
    changes: dict[str, object] = {}
    was_admin = any(r.name == "admin" for r in user.roles) and user.is_active

    if data.full_name is not None and data.full_name != user.full_name:
        user.full_name = data.full_name
        changes["full_name"] = data.full_name
    if data.roles is not None:
        new_roles = _resolve_roles(db, principal.organization_id, data.roles)
        if {r.name for r in new_roles} != {r.name for r in user.roles}:
            user.roles = new_roles
            changes["roles"] = sorted(r.name for r in new_roles)
    if data.is_active is not None and data.is_active != user.is_active:
        if user.id == principal.user_id and not data.is_active:
            raise bad_request("You cannot deactivate your own account", "self_deactivation")
        user.is_active = data.is_active
        changes["is_active"] = data.is_active

    is_admin_now = any(r.name == "admin" for r in user.roles) and user.is_active
    if was_admin and not is_admin_now:
        db.flush()
        if _admin_count(db, principal.organization_id) == 0:
            db.rollback()
            raise bad_request("The organization must keep at least one active admin", "last_admin")

    if changes:
        if changes.get("is_active") is False or "roles" in changes:
            revoke_all_sessions(db, user.id)  # access changes take effect immediately
        audit.record(
            db,
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            action="user.update",
            target_type="user",
            target_id=user.id,
            details=changes,
            ip_address=principal.ip_address,
        )
    db.commit()
    return user


def unlock_user(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    user = get_user(db, principal, user_id)
    user.locked_until = None
    user.failed_login_count = 0
    audit.record(
        db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
        action="user.unlock", target_type="user", target_id=user.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()
    return user


def list_sessions(db: Session, principal: Principal, user_id: uuid.UUID) -> list[UserSession]:
    get_user(db, principal, user_id)
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.organization_id == principal.organization_id,
            )
            .order_by(UserSession.created_at.desc())
            .limit(100)
        ).all()
    )


def revoke_sessions(db: Session, principal: Principal, user_id: uuid.UUID) -> None:
    user = get_user(db, principal, user_id)
    revoke_all_sessions(db, user.id)
    audit.record(
        db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
        action="session.revoke_all", target_type="user", target_id=user.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()


def login_history(
    db: Session, principal: Principal, params: PageParams, user_id: uuid.UUID | None = None
) -> tuple[list[LoginHistory], int]:
    stmt = select(LoginHistory).where(LoginHistory.organization_id == principal.organization_id)
    if user_id:
        stmt = stmt.where(LoginHistory.user_id == user_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(LoginHistory.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).all()
    return list(rows), total
