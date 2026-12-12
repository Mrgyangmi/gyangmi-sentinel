"""Import every model so Alembic and SQLAlchemy see the full metadata."""

from app.models.access import (
    LoginHistory,
    Permission,
    Role,
    User,
    UserSession,
    role_permissions,
    user_roles,
)
from app.models.audit import AuditLog
from app.models.organization import Organization

__all__ = [
    "AuditLog",
    "LoginHistory",
    "Organization",
    "Permission",
    "Role",
    "User",
    "UserSession",
    "role_permissions",
    "user_roles",
]
