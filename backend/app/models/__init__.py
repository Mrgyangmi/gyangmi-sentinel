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
from app.models.attack import (
    AttackTactic,
    AttackTechnique,
    AttackVersion,
    IncidentTechnique,
    RuleTechnique,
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
from app.models.endpoints import AgentPolicy, Endpoint, EnrollmentToken
from app.models.incidents import (
    EvidenceCustody,
    Incident,
    IncidentAlert,
    IncidentEvidence,
    IncidentHistory,
    IncidentNote,
)
from app.models.intel import ThreatFeed, ThreatIndicator
from app.models.logs import IngestionFailure, LogSource, SecurityEventBatch
from app.models.organization import Organization
from app.models.reports import Report, ReportSchedule
from app.models.response import ResponseExecution, ResponsePlaybook, ResponseStepRun

__all__ = [
    "Report",
    "ReportSchedule",
    "ResponseExecution",
    "ResponsePlaybook",
    "ResponseStepRun",
    "AttackTactic",
    "AttackTechnique",
    "AttackVersion",
    "IncidentTechnique",
    "RuleTechnique",
    "EvidenceCustody",
    "Incident",
    "IncidentAlert",
    "IncidentEvidence",
    "IncidentHistory",
    "IncidentNote",
    "ThreatFeed",
    "ThreatIndicator",
    "AgentPolicy",
    "Endpoint",
    "EnrollmentToken",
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
