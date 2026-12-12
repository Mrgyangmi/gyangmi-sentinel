"""Seed the permission catalogue, organizations with built-in roles, and first admin."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import security
from app.core.errors import bad_request, conflict
from app.core.permissions import BUILTIN_ROLES, PERMISSIONS
from app.models import Organization, Permission, Role, User
from app.services import audit


def sync_permissions(db: Session) -> dict[str, Permission]:
    existing = {p.code: p for p in db.scalars(select(Permission)).all()}
    for code, description in PERMISSIONS.items():
        if code in existing:
            existing[code].description = description
        else:
            existing[code] = Permission(code=code, description=description)
            db.add(existing[code])
    db.flush()
    return existing


def sync_builtin_roles(db: Session, org: Organization) -> dict[str, Role]:
    perms = sync_permissions(db)
    roles = {
        r.name: r for r in db.scalars(select(Role).where(Role.organization_id == org.id)).all()
    }
    for name, (description, codes) in BUILTIN_ROLES.items():
        role = roles.get(name)
        if role is None:
            role = Role(organization_id=org.id, name=name, is_system=True)
            db.add(role)
            roles[name] = role
        role.description = description
        role.is_system = True
        role.permissions = [perms[c] for c in codes]
    db.flush()
    return roles


def create_organization(db: Session, name: str, slug: str) -> Organization:
    if db.scalar(select(Organization.id).where(Organization.slug == slug)):
        raise conflict(f"Organization '{slug}' already exists")
    org = Organization(name=name, slug=slug)
    db.add(org)
    db.flush()
    sync_builtin_roles(db, org)
    return org


def create_admin(db: Session, org: Organization, email: str, full_name: str, password: str) -> User:
    email = email.lower()
    errors = security.password_policy_errors(password, email)
    if errors:
        raise bad_request("Password " + "; ".join(errors), "weak_password")
    roles = sync_builtin_roles(db, org)
    user = User(
        organization_id=org.id,
        email=email,
        full_name=full_name,
        password_hash=security.hash_password(password),
        roles=[roles["admin"]],
    )
    db.add(user)
    db.flush()
    audit.record(
        db, organization_id=org.id, action="user.bootstrap_admin",
        target_type="user", target_id=user.id, details={"email": email},
    )  # fmt: skip
    return user
