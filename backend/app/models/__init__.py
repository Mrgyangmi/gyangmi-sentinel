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
from app.models.detection import (
    Alert,
    AlertHistory,
    DetectionExecution,
    DetectionRule,
    DetectionRuleVersion,
    Notification,
    SuppressionRule,
)
from app.models.logs import IngestionFailure, LogSource, SecurityEventBatch
from app.models.organization import Organization

__all__ = [
    "Alert",
    "AlertHistory",
    "DetectionExecution",
    "DetectionRule",
    "DetectionRuleVersion",
    "Notification",
    "SuppressionRule",
    "AuditLog",
    "IngestionFailure",
    "LogSource",
    "LoginHistory",
    "Organization",
    "Permission",
    "Role",
    "SecurityEventBatch",
    "User",
    "UserSession",
    "role_permissions",
    "user_roles",
]
