"""Reports: collect data for a period, render PDF or CSV, store with SHA-256, and run schedules.

Every report states its period, when and by whom it was generated, and what it does not show.
The compliance report collects evidence for a reviewer; it is not a certification and does not
state that any standard is met.
"""

from __future__ import annotations

import csv
import hashlib
import io
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import bad_request, conflict, forbidden, not_found
from app.models import (
    Alert,
    AuditLog,
    DetectionRule,
    Endpoint,
    Incident,
    IncidentAlert,
    LoginHistory,
    LogSource,
    Organization,
    Report,
    ReportSchedule,
    ResponseExecution,
    Role,
    ThreatIndicator,
    User,
)
from app.services import attack, audit
from app.services import incidents as incident_service
from app.services.principal import Principal

MAX_ROWS = 5000
MAX_PERIOD = timedelta(days=366)
FREQUENCY = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}

NOT_PROOF = (
    "Alerts and ATT&CK mappings are indicators produced by detection rules; they are not proof "
    "of an attack. Data marked synthetic is test data."
)


@dataclass
class Section:
    title: str
    columns: list[str]
    rows: list[list[Any]]
    note: str = ""


@dataclass
class ReportData:
    title: str
    period_start: datetime
    period_end: datetime
    sections: list[Section] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return sum(len(s.rows) for s in self.sections)


@dataclass(frozen=True)
class ReportType:
    label: str
    description: str
    permissions: tuple[str, ...]
    uses_period: bool
    build: Callable[[Session, uuid.UUID, datetime, datetime], ReportData]


def _fmt(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.1f}"
    return str(value)


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} days"


def _names(db: Session, org_id: uuid.UUID) -> dict[uuid.UUID, str]:
    return dict(db.execute(select(User.id, User.email).where(User.organization_id == org_id)).all())


def _limited(rows: list[list[Any]], what: str) -> tuple[list[list[Any]], str]:
    if len(rows) > MAX_ROWS:
        return rows[:MAX_ROWS], f"Only the first {MAX_ROWS} {what} are listed."
    return rows, ""


# ------------------------------------------------------------------ builders


def _alert_section(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> list[Section]:
    in_period = (Alert.organization_id == org, Alert.created_at >= start, Alert.created_at < end)
    by_sev = dict(
        db.execute(
            select(Alert.severity, func.count()).where(*in_period).group_by(Alert.severity)
        ).all()
    )
    by_status = dict(
        db.execute(
            select(Alert.status, func.count()).where(*in_period).group_by(Alert.status)
        ).all()
    )
    synthetic = db.scalar(select(func.count()).where(*in_period, Alert.synthetic.is_(True))) or 0
    mtta = db.scalar(
        select(func.avg(func.extract("epoch", Alert.acknowledged_at - Alert.created_at))).where(
            *in_period, Alert.acknowledged_at.is_not(None)
        )
    )
    mttr = db.scalar(
        select(func.avg(func.extract("epoch", Alert.resolved_at - Alert.created_at))).where(
            *in_period, Alert.resolved_at.is_not(None)
        )
    )
    top = db.execute(
        select(DetectionRule.name, func.count())
        .select_from(Alert)
        .join(DetectionRule, DetectionRule.id == Alert.rule_id)
        .where(*in_period)
        .group_by(DetectionRule.name)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    total = sum(by_sev.values())
    return [
        Section(
            "Alerts",
            ["Measure", "Value"],
            [
                ["Alerts raised", total],
                *[
                    [f"Severity {s}", by_sev.get(s, 0)]
                    for s in ("critical", "high", "medium", "low")
                ],
                *[[f"Now {s}", n] for s, n in sorted(by_status.items())],
                ["Of which synthetic test data", synthetic],
                ["Mean time to acknowledge", _duration(float(mtta) if mtta is not None else None)],
                ["Mean time to resolve", _duration(float(mttr) if mttr is not None else None)],
            ],
        ),
        Section("Rules that raised most alerts", ["Rule", "Alerts"], [list(r) for r in top]),
    ]


def _incident_figures(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> Section:
    opened = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org, Incident.opened_at >= start, Incident.opened_at < end
        )
    )
    resolved = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org,
            Incident.resolved_at >= start,
            Incident.resolved_at < end,
        )
    )
    active = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org, Incident.status.in_(incident_service.OPEN_STATUSES)
        )
    )
    mttr = db.scalar(
        select(func.avg(func.extract("epoch", Incident.resolved_at - Incident.opened_at))).where(
            Incident.organization_id == org,
            Incident.resolved_at >= start,
            Incident.resolved_at < end,
        )
    )
    return Section(
        "Incidents",
        ["Measure", "Value"],
        [
            ["Opened in period", opened or 0],
            ["Resolved in period", resolved or 0],
            ["Active now", active or 0],
            [
                "Mean time to resolve (resolved in period)",
                _duration(float(mttr) if mttr is not None else None),
            ],
        ],
    )


def build_summary(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    data = ReportData("Security summary", start, end)
    data.sections += _alert_section(db, org, start, end)
    data.sections.append(_incident_figures(db, org, start, end))
    endpoints = dict(
        db.execute(
            select(Endpoint.status, func.count())
            .where(Endpoint.organization_id == org)
            .group_by(Endpoint.status)
        ).all()
    )
    data.sections.append(
        Section(
            "Endpoints now", ["Status", "Endpoints"], [[k, v] for k, v in sorted(endpoints.items())]
        )
    )
    data.notes.append(NOT_PROOF)
    return data


def build_alerts(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    names = _names(db, org)
    rows = [
        [
            _fmt(a.created_at),
            a.severity,
            a.status,
            a.title,
            a.event_count,
            a.risk_score,
            names.get(a.assignee_id, "") if a.assignee_id else "",
            a.resolution or "",
            ", ".join(a.attack_techniques),
            _fmt(a.synthetic),
        ]
        for a in db.scalars(
            select(Alert)
            .where(Alert.organization_id == org, Alert.created_at >= start, Alert.created_at < end)
            .order_by(Alert.created_at)
            .limit(MAX_ROWS + 1)
        ).all()
    ]
    rows, note = _limited(rows, "alerts")
    data = ReportData("Alerts", start, end)
    data.sections += _alert_section(db, org, start, end)
    data.sections.append(
        Section(
            "Alert list",
            [
                "Created",
                "Severity",
                "Status",
                "Title",
                "Events",
                "Risk",
                "Assignee",
                "Resolution",
                "ATT&CK",
                "Synthetic",
            ],
            rows,
            note,
        )
    )
    data.notes.append(NOT_PROOF)
    return data


def build_incidents(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    names = _names(db, org)
    counts = dict(
        db.execute(
            select(IncidentAlert.incident_id, func.count()).group_by(IncidentAlert.incident_id)
        ).all()
    )
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.organization_id == org, Incident.opened_at >= start, Incident.opened_at < end
        )
        .order_by(Incident.number)
        .limit(MAX_ROWS + 1)
    ).all()
    rows = []
    for i in incidents:
        techniques = attack.incident_techniques(db, i.id)
        rows.append(
            [
                incident_service.ref(i),
                i.title,
                i.severity,
                i.status,
                i.classification.replace("_", " "),
                names.get(i.assignee_id, "") if i.assignee_id else "",
                _fmt(i.opened_at),
                _fmt(i.resolved_at),
                counts.get(i.id, 0),
                ", ".join(f"{t['technique_id']} ({t['confidence']})" for t in techniques),
                i.resolution_summary or "",
            ]
        )
    rows, note = _limited(rows, "incidents")
    data = ReportData("Incidents", start, end)
    data.sections.append(_incident_figures(db, org, start, end))
    data.sections.append(
        Section(
            "Incidents opened in period",
            [
                "Ref",
                "Title",
                "Severity",
                "Status",
                "Classification",
                "Assignee",
                "Opened",
                "Resolved",
                "Alerts",
                "ATT&CK (analyst)",
                "Resolution summary",
            ],
            rows,
            note,
        )
    )
    data.notes.append(
        "ATT&CK techniques listed here were recorded by analysts with the stated confidence."
    )
    return data


def build_user_activity(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    names = _names(db, org)
    logins = db.execute(
        select(
            LoginHistory.email,
            LoginHistory.success,
            func.count(),
            func.max(LoginHistory.created_at),
        )
        .where(
            LoginHistory.organization_id == org,
            LoginHistory.created_at >= start,
            LoginHistory.created_at < end,
        )
        .group_by(LoginHistory.email, LoginHistory.success)
    ).all()
    per_user: dict[str, list[Any]] = {}
    for email, success, n, last in logins:
        row = per_user.setdefault(email, [email, 0, 0, None])
        row[1 if success else 2] += n
        if success and (row[3] is None or last > row[3]):
            row[3] = last
    actions = db.execute(
        select(AuditLog.actor_user_id, AuditLog.action, func.count())
        .where(
            AuditLog.organization_id == org,
            AuditLog.created_at >= start,
            AuditLog.created_at < end,
            AuditLog.actor_user_id.is_not(None),
        )
        .group_by(AuditLog.actor_user_id, AuditLog.action)
        .order_by(func.count().desc())
    ).all()
    users = db.scalars(select(User).where(User.organization_id == org).order_by(User.email)).all()
    data = ReportData("User activity", start, end)
    data.sections.append(
        Section(
            "Sign-ins",
            ["User", "Successful", "Failed", "Last success"],
            [[r[0], r[1], r[2], _fmt(r[3])] for r in sorted(per_user.values())],
        )
    )
    data.sections.append(
        Section(
            "Actions by user",
            ["User", "Action", "Count"],
            [[names.get(u, str(u)), a, n] for u, a, n in actions],
        )
    )
    data.sections.append(
        Section(
            "Accounts now",
            ["User", "Active", "MFA", "Roles", "Last login"],
            [
                [
                    u.email,
                    _fmt(u.is_active),
                    _fmt(u.mfa_enabled),
                    ", ".join(r.name for r in u.roles),
                    _fmt(u.last_login_at),
                ]
                for u in users
            ],
        )
    )
    return data


def build_audit(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    names = _names(db, org)
    rows = [
        [
            _fmt(e.created_at),
            names.get(e.actor_user_id, "system") if e.actor_user_id else "system",
            e.action,
            e.target_type,
            e.target_id or "",
            e.ip_address or "",
        ]
        for e in db.scalars(
            select(AuditLog)
            .where(
                AuditLog.organization_id == org,
                AuditLog.created_at >= start,
                AuditLog.created_at < end,
            )
            .order_by(AuditLog.created_at)
            .limit(MAX_ROWS + 1)
        ).all()
    ]
    rows, note = _limited(rows, "audit entries")
    data = ReportData("Audit trail", start, end)
    data.sections.append(
        Section(
            "Audit entries",
            ["Time", "Actor", "Action", "Target type", "Target", "IP address"],
            rows,
            note,
        )
    )
    data.notes.append("Secrets are redacted from audit details when they are recorded.")
    return data


def build_endpoints(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    rows = [
        [
            e.display_name or e.hostname,
            e.os_name or e.os_family,
            e.os_version or "",
            e.status,
            e.agent_version or "",
            ", ".join(e.ip_addresses),
            _fmt(e.last_seen_at),
            _fmt(e.enrolled_at),
        ]
        for e in db.scalars(
            select(Endpoint).where(Endpoint.organization_id == org).order_by(Endpoint.hostname)
        ).all()
    ]
    data = ReportData("Endpoints", start, end)
    data.sections.append(
        Section(
            "Endpoint inventory (at generation time)",
            [
                "Endpoint",
                "OS",
                "OS version",
                "Status",
                "Agent",
                "IP addresses",
                "Last seen",
                "Enrolled",
            ],
            rows,
        )
    )
    return data


def build_intel(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    by = db.execute(
        select(ThreatIndicator.type, ThreatIndicator.status, func.count())
        .where(ThreatIndicator.organization_id == org)
        .group_by(ThreatIndicator.type, ThreatIndicator.status)
    ).all()
    hits = db.scalars(
        select(ThreatIndicator)
        .where(
            ThreatIndicator.organization_id == org,
            ThreatIndicator.last_hit_at >= start,
            ThreatIndicator.last_hit_at < end,
        )
        .order_by(ThreatIndicator.hit_count.desc())
        .limit(500)
    ).all()
    data = ReportData("Threat intelligence", start, end)
    data.sections.append(
        Section(
            "Indicators (at generation time)",
            ["Type", "Status", "Count"],
            [list(r) for r in sorted(by)],
        )
    )
    data.sections.append(
        Section(
            "Indicators seen in events during the period",
            ["Type", "Value", "Status", "Confidence", "Source", "Hits (total)", "Last hit"],
            [
                [
                    i.type,
                    i.value,
                    i.status,
                    i.confidence,
                    i.source_name,
                    i.hit_count,
                    _fmt(i.last_hit_at),
                ]
                for i in hits
            ],
        )
    )
    data.notes.append(
        "An indicator match is a lead to investigate, not proof of compromise. "
        "Unverified indicators have not been reviewed by an analyst."
    )
    return data


def build_mitre(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    principal = Principal(
        user_id=uuid.UUID(int=0), organization_id=org, session_id=uuid.UUID(int=0), email="report"
    )
    cov = attack.coverage(db, principal, None)
    data = ReportData(f"MITRE ATT&CK coverage (v{cov['version']})", start, end)
    data.sections.append(
        Section(
            "Coverage by tactic",
            ["Tactic", "ID", "Covered", "Techniques"],
            [[t["name"], t["id"], t["covered"], t["total"]] for t in cov["tactics"]],
        )
    )
    gaps = attack.gaps(db, principal, None, None)
    data.sections.append(
        Section(
            "Techniques without an enabled rule",
            ["ID", "Technique", "Tactic"],
            [[g["id"], g["name"], g["tactic"]] for g in gaps],
        )
    )
    data.notes.append(cov["note"])
    data.notes.append("ATT&CK® is a registered trademark of The MITRE Corporation.")
    return data


def build_retention(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    rows = [
        [
            s.name,
            s.source_type,
            _fmt(s.is_active),
            s.retention_days,
            s.events_accepted_total,
            _fmt(s.last_seen_at),
        ]
        for s in db.scalars(
            select(LogSource).where(LogSource.organization_id == org).order_by(LogSource.name)
        ).all()
    ]
    data = ReportData("Log retention", start, end)
    data.sections.append(
        Section(
            "Log sources (at generation time)",
            ["Source", "Type", "Active", "Retention (days)", "Events accepted", "Last event"],
            rows,
        )
    )
    data.notes.append(
        "Retention is applied by an administrator from Log Explorer → Sources "
        "(events older than the retention period are deleted from Elasticsearch)."
    )
    return data


def build_response(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    names = _names(db, org)
    rows = [
        [
            _fmt(e.created_at),
            e.playbook_name,
            e.target_type,
            e.target_label,
            e.mode,
            e.status,
            names.get(e.requested_by, "") if e.requested_by else "automatic",
            _fmt(e.finished_at),
        ]
        for e in db.scalars(
            select(ResponseExecution)
            .where(
                ResponseExecution.organization_id == org,
                ResponseExecution.created_at >= start,
                ResponseExecution.created_at < end,
            )
            .order_by(ResponseExecution.created_at)
            .limit(MAX_ROWS + 1)
        ).all()
    ]
    rows, note = _limited(rows, "runs")
    decisions = db.execute(
        select(AuditLog.action, func.count())
        .where(
            AuditLog.organization_id == org,
            AuditLog.created_at >= start,
            AuditLog.created_at < end,
            AuditLog.action.in_(
                ("response.approve", "response.reject", "response.manual_done", "response.rollback")
            ),
        )
        .group_by(AuditLog.action)
    ).all()
    data = ReportData("Response activity", start, end)
    data.sections.append(Section("Decisions", ["Decision", "Count"], [list(d) for d in decisions]))
    data.sections.append(
        Section(
            "Playbook runs",
            [
                "Started",
                "Playbook",
                "Target type",
                "Target",
                "Mode",
                "Status",
                "Requested by",
                "Finished",
            ],
            rows,
            note,
        )
    )
    data.notes.append(
        "Sentinel performs only actions inside Sentinel and approved webhooks. "
        "Manual tasks were performed by people outside Sentinel."
    )
    return data


def build_compliance(db: Session, org: uuid.UUID, start: datetime, end: datetime) -> ReportData:
    s = get_settings()
    users = db.scalars(select(User).where(User.organization_id == org)).all()
    active = [u for u in users if u.is_active]
    mfa = sum(1 for u in active if u.mfa_enabled)
    admins = db.scalar(
        select(func.count())
        .select_from(User)
        .join(User.roles)
        .where(User.organization_id == org, User.is_active.is_(True), Role.name == "admin")
    )
    audit_count = db.scalar(
        select(func.count()).where(
            AuditLog.organization_id == org, AuditLog.created_at >= start, AuditLog.created_at < end
        )
    )
    failed = db.scalar(
        select(func.count()).where(
            LoginHistory.organization_id == org,
            LoginHistory.success.is_(False),
            LoginHistory.created_at >= start,
            LoginHistory.created_at < end,
        )
    )
    sources = db.scalars(
        select(LogSource).where(LogSource.organization_id == org, LogSource.is_active.is_(True))
    ).all()
    rules = db.scalar(
        select(func.count()).where(
            DetectionRule.organization_id == org, DetectionRule.is_enabled.is_(True)
        )
    )
    alerts = db.scalar(
        select(func.count()).where(
            Alert.organization_id == org, Alert.created_at >= start, Alert.created_at < end
        )
    )
    unack = db.scalar(
        select(func.count()).where(Alert.organization_id == org, Alert.status == "new")
    )
    incidents = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org, Incident.opened_at >= start, Incident.opened_at < end
        )
    )
    closed_no_summary = db.scalar(
        select(func.count()).where(
            Incident.organization_id == org,
            Incident.status.in_(("resolved", "closed")),
            Incident.resolution_summary.is_(None),
        )
    )
    indicators = db.scalar(select(func.count()).where(ThreatIndicator.organization_id == org))
    # Rows: area, evidence, value, related controls (for orientation only).
    rows = [
        [
            "Access control",
            "Active user accounts",
            len(active),
            "ISO/IEC 27001:2022 A.5.15, A.5.18",
        ],
        ["Access control", "Active accounts with the admin role", admins or 0, "A.8.2"],
        ["Authentication", "Active accounts with MFA enabled", f"{mfa} of {len(active)}", "A.8.5"],
        [
            "Authentication",
            "Password policy enforced by the server",
            f"min {s.password_min_length} chars, upper, lower, digit, symbol; Argon2id hashes",
            "A.5.17",
        ],
        [
            "Authentication",
            "Account lockout",
            f"{s.max_failed_logins} failures → {s.lockout_minutes} min",
            "A.8.5",
        ],
        ["Authentication", "Failed sign-ins in period", failed or 0, "A.8.5, A.8.16"],
        [
            "Sessions",
            "Access token / refresh token lifetime",
            f"{s.access_token_ttl_minutes} min / {s.refresh_token_ttl_days} days",
            "A.8.5",
        ],
        ["Logging", "Audit log entries in period", audit_count or 0, "A.8.15"],
        ["Logging", "Active log sources", len(sources), "A.8.15"],
        [
            "Logging",
            "Shortest / longest source retention (days)",
            f"{min((x.retention_days for x in sources), default=0)} / "
            f"{max((x.retention_days for x in sources), default=0)}",
            "A.8.15",
        ],
        ["Monitoring", "Enabled detection rules", rules or 0, "A.8.16"],
        ["Monitoring", "Alerts raised in period", alerts or 0, "A.8.16"],
        ["Monitoring", "Alerts not yet acknowledged (now)", unack or 0, "A.8.16"],
        ["Incident management", "Incidents opened in period", incidents or 0, "A.5.24–A.5.26"],
        [
            "Incident management",
            "Resolved/closed incidents without a resolution summary",
            closed_no_summary or 0,
            "A.5.27",
        ],
        ["Threat intelligence", "Threat indicators", indicators or 0, "A.5.7"],
    ]
    org_name = db.scalar(select(Organization.name).where(Organization.id == org))
    data = ReportData("Compliance evidence", start, end)
    data.sections.append(
        Section(
            "Evidence collected by Gyangmi Sentinel",
            ["Area", "Evidence", "Value", "Related controls (orientation only)"],
            rows,
        )
    )
    data.notes += [
        f"Evidence pack for {org_name}. This is EVIDENCE for review by your auditor or security "
        "team. It is NOT a certification and does not state that any standard or control is met.",
        "The 'related controls' column is an orientation aid that points to ISO/IEC 27001:2022 "
        "Annex A topics; your organization decides which controls apply and how they are met.",
    ]
    return data


REPORT_TYPES: dict[str, ReportType] = {
    "security_summary": ReportType(
        "Security summary",
        "Alerts, incidents and endpoints in figures",
        ("alerts:read", "incidents:read", "endpoints:read"),
        True,
        build_summary,
    ),
    "alerts": ReportType(
        "Alerts", "Every alert raised in the period", ("alerts:read",), True, build_alerts
    ),
    "incidents": ReportType(
        "Incidents", "Incidents opened in the period", ("incidents:read",), True, build_incidents
    ),
    "user_activity": ReportType(
        "User activity",
        "Sign-ins, actions per user and accounts",
        ("audit:read", "users:read"),
        True,
        build_user_activity,
    ),
    "audit": ReportType(
        "Audit trail", "Every audit entry in the period", ("audit:read",), True, build_audit
    ),
    "endpoints": ReportType(
        "Endpoints", "Endpoint inventory", ("endpoints:read",), False, build_endpoints
    ),
    "threat_intel": ReportType(
        "Threat intelligence", "Indicators and matches", ("intel:read",), True, build_intel
    ),
    "mitre": ReportType(
        "MITRE ATT&CK coverage",
        "Coverage by tactic and gaps",
        ("mitre:read", "rules:read"),
        False,
        build_mitre,
    ),
    "retention": ReportType(
        "Log retention", "Sources and their retention", ("sources:read",), False, build_retention
    ),
    "response": ReportType(
        "Response activity", "Playbook runs and decisions", ("response:read",), True, build_response
    ),
    "compliance": ReportType(
        "Compliance evidence",
        "Evidence for an auditor (not a certification)",
        ("audit:read", "users:read", "settings:read"),
        True,
        build_compliance,
    ),
}


def catalogue(principal: Principal) -> list[dict[str, Any]]:
    return [
        {
            "type": k,
            "label": t.label,
            "description": t.description,
            "uses_period": t.uses_period,
            "permissions": list(t.permissions),
            "allowed": all(principal.has(p) for p in t.permissions),
        }
        for k, t in REPORT_TYPES.items()
    ]


def _check_type(principal: Principal, report_type: str) -> ReportType:
    rt = REPORT_TYPES.get(report_type)
    if rt is None:
        raise bad_request(f"Unknown report type '{report_type}'")
    missing = [p for p in rt.permissions if not principal.has(p)]
    if missing:
        raise forbidden(f"This report needs: {', '.join(missing)}")
    return rt


# ------------------------------------------------------------------ rendering


def render_csv(data: ReportData, meta: list[tuple[str, str]]) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    for k, v in meta:
        w.writerow([f"# {k}", v])
    for note in data.notes:
        w.writerow(["# Note", note])
    for section in data.sections:
        w.writerow([])
        w.writerow([f"## {section.title}"])
        w.writerow(section.columns)
        for row in section.rows:
            # Neutralize spreadsheet formulas (CSV injection).
            w.writerow([("'" + c) if (c := _fmt(v)) and c[0] in "=+-@\t\r" else c for v in row])
        if section.note:
            w.writerow([f"# {section.note}"])
    return ("﻿" + out.getvalue()).encode("utf-8")


def _latin(text: str) -> str:
    """The built-in PDF fonts cover Latin-1; replace other characters visibly."""
    table = {
        "→": "->",
        "–": "-",
        "—": "-",
        "…": "...",
        "®": "(R)",
        "≥": ">=",
        "“": '"',
        "”": '"',
        "’": "'",
        "✓": "v",
    }
    text = "".join(table.get(ch, ch) for ch in text)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def render_pdf(data: ReportData, meta: list[tuple[str, str]]) -> bytes:
    from fpdf import FPDF
    from fpdf.fonts import FontFace

    footer = _latin(f"Gyangmi Sentinel - {data.title}")

    class _Pdf(FPDF):
        def footer(self) -> None:
            self.set_y(-10)
            self.set_font("Helvetica", "I", 7)
            self.cell(0, 4, f"{footer}  |  page {self.page_no()}/{{nb}}", align="R")

    pdf = _Pdf(orientation="L", format="A4")
    pdf.set_title(_latin(data.title))
    pdf.set_creator("Gyangmi Sentinel")
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.set_margins(12, 12, 12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 9, _latin(data.title), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for k, v in meta:
        pdf.cell(0, 5, _latin(f"{k}: {v}"), new_x="LMARGIN", new_y="NEXT")
    for note in data.notes:
        pdf.ln(1)
        pdf.set_font("Helvetica", "I", 8)
        pdf.multi_cell(0, 4, _latin(note), new_x="LMARGIN", new_y="NEXT")
    heading = FontFace(emphasis="BOLD", fill_color=(226, 232, 240))
    for section in data.sections:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, _latin(section.title), new_x="LMARGIN", new_y="NEXT")
        if not section.rows:
            pdf.set_font("Helvetica", "I", 8)
            pdf.cell(0, 5, "None.", new_x="LMARGIN", new_y="NEXT")
            continue
        pdf.set_font("Helvetica", "", 7.5)
        with pdf.table(headings_style=heading, line_height=4, padding=1) as table:
            table.row([_latin(c) for c in section.columns])
            for r in section.rows:
                table.row([_latin(_fmt(v))[:400] for v in r])
        if section.note:
            pdf.set_font("Helvetica", "I", 8)
            pdf.cell(0, 5, _latin(section.note), new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


# ------------------------------------------------------------------ generate and store


def _period(
    rt: ReportType, start: datetime | None, end: datetime | None
) -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    end = end or now
    start = start or end - timedelta(days=7)
    if start.tzinfo is None or end.tzinfo is None:
        raise bad_request("Times need a time zone (for example 2026-12-01T00:00:00Z)")
    if start >= end:
        raise bad_request("The period start must be before its end")
    if end - start > MAX_PERIOD:
        raise bad_request("The period can be at most 366 days")
    return start, end


def generate(
    db: Session,
    org_id: uuid.UUID,
    report_type: str,
    fmt: str,
    start: datetime,
    end: datetime,
    requested_by: uuid.UUID | None,
    requested_by_label: str,
    schedule_id: uuid.UUID | None = None,
) -> Report:
    rt = REPORT_TYPES[report_type]
    now = datetime.now(UTC)
    org_name = db.scalar(select(Organization.name).where(Organization.id == org_id)) or ""
    report = Report(
        organization_id=org_id,
        report_type=report_type,
        title=rt.label,
        format=fmt,
        period_start=start,
        period_end=end,
        status="completed",
        requested_by=requested_by,
        schedule_id=schedule_id,
    )
    try:
        data = rt.build(db, org_id, start, end)
        period = f"{_fmt(start)} to {_fmt(end)}" if rt.uses_period else f"snapshot at {_fmt(now)}"
        meta = [
            ("Organization", org_name),
            ("Period", period),
            ("Generated", _fmt(now)),
            ("Generated by", requested_by_label),
            ("Sentinel version", _version()),
        ]
        content = render_pdf(data, meta) if fmt == "pdf" else render_csv(data, meta)
        report.title = data.title
        report.content = content
        report.size = len(content)
        report.sha256 = hashlib.sha256(content).hexdigest()
        report.row_count = data.row_count
    except Exception as exc:  # noqa: BLE001 - a failed report is stored with its error
        db.rollback()
        report.status = "failed"
        report.error = str(exc)[:2000] or exc.__class__.__name__
    db.add(report)
    db.flush()
    audit.record(
        db,
        organization_id=org_id,
        actor_user_id=requested_by,
        action="report.generate",
        target_type="report",
        target_id=report.id,
        details={
            "type": report_type,
            "format": fmt,
            "status": report.status,
            "sha256": report.sha256,
        },
    )
    db.commit()
    return report


def _version() -> str:
    from app import __version__

    return __version__


def create_report(
    db: Session,
    principal: Principal,
    report_type: str,
    fmt: str,
    start: datetime | None,
    end: datetime | None,
) -> Report:
    rt = _check_type(principal, report_type)
    start, end = _period(rt, start, end)
    return generate(
        db,
        principal.organization_id,
        report_type,
        fmt,
        start,
        end,
        principal.user_id,
        principal.email,
    )


def list_reports(
    db: Session, principal: Principal, offset: int, limit: int
) -> tuple[list[Report], int]:
    allowed = [k for k, t in REPORT_TYPES.items() if all(principal.has(p) for p in t.permissions)]
    stmt = select(Report).where(
        Report.organization_id == principal.organization_id, Report.report_type.in_(allowed)
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(Report.created_at.desc()).offset(offset).limit(limit)).all()
    return list(items), total


def get_report(db: Session, principal: Principal, report_id: uuid.UUID) -> Report:
    report = db.get(Report, report_id)
    if report is None or report.organization_id != principal.organization_id:
        raise not_found("Report")
    _check_type(principal, report.report_type)
    return report


def download(db: Session, principal: Principal, report_id: uuid.UUID) -> Report:
    report = get_report(db, principal, report_id)
    if report.status != "completed" or report.content is None:
        raise bad_request("This report failed and has no file")
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="report.download",
        target_type="report",
        target_id=report.id,
        details={"type": report.report_type, "sha256": report.sha256},
        ip_address=principal.ip_address,
    )
    db.commit()
    return report


def delete_report(db: Session, principal: Principal, report_id: uuid.UUID) -> None:
    report = get_report(db, principal, report_id)
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="report.delete",
        target_type="report",
        target_id=report.id,
        details={"type": report.report_type, "sha256": report.sha256},
        ip_address=principal.ip_address,
    )
    db.delete(report)
    db.commit()


# ------------------------------------------------------------------ schedules


def _add_month(when: datetime) -> datetime:
    year, month = (when.year + 1, 1) if when.month == 12 else (when.year, when.month + 1)
    return when.replace(year=year, month=month, day=1)


def next_run(frequency: str, after: datetime) -> datetime:
    """Next period boundary (midnight UTC; Mondays for weekly; the 1st for monthly)."""
    midnight = after.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    if frequency == "daily":
        return midnight + timedelta(days=1)
    if frequency == "weekly":
        return midnight + timedelta(days=7 - midnight.weekday())
    return _add_month(midnight)


def previous_period(frequency: str, run_at: datetime) -> tuple[datetime, datetime]:
    if frequency == "monthly":
        end = run_at.replace(day=1)
        start = (end - timedelta(days=1)).replace(day=1)
        return start, end
    return run_at - FREQUENCY[frequency], run_at


def list_schedules(db: Session, principal: Principal) -> list[ReportSchedule]:
    return list(
        db.scalars(
            select(ReportSchedule)
            .where(ReportSchedule.organization_id == principal.organization_id)
            .order_by(ReportSchedule.name)
        ).all()
    )


def create_schedule(db: Session, principal: Principal, data: Any) -> ReportSchedule:
    _check_type(principal, data.report_type)
    exists = db.scalar(
        select(ReportSchedule.id).where(
            ReportSchedule.organization_id == principal.organization_id,
            func.lower(ReportSchedule.name) == data.name.lower(),
        )
    )
    if exists:
        raise conflict("A schedule with this name already exists")
    sched = ReportSchedule(
        organization_id=principal.organization_id,
        name=data.name,
        report_type=data.report_type,
        format=data.format,
        frequency=data.frequency,
        is_enabled=data.is_enabled,
        next_run_at=next_run(data.frequency, datetime.now(UTC)),
        created_by=principal.user_id,
    )
    db.add(sched)
    db.flush()
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="report.schedule_create",
        target_type="report_schedule",
        target_id=sched.id,
        details={"type": data.report_type, "frequency": data.frequency},
        ip_address=principal.ip_address,
    )
    db.commit()
    return sched


def get_schedule(db: Session, principal: Principal, schedule_id: uuid.UUID) -> ReportSchedule:
    sched = db.get(ReportSchedule, schedule_id)
    if sched is None or sched.organization_id != principal.organization_id:
        raise not_found("Report schedule")
    return sched


def update_schedule(
    db: Session, principal: Principal, schedule_id: uuid.UUID, data: Any
) -> ReportSchedule:
    sched = get_schedule(db, principal, schedule_id)
    _check_type(principal, sched.report_type)
    changes = data.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(sched, key, value)
    if "frequency" in changes or (changes.get("is_enabled") is True):
        sched.next_run_at = next_run(sched.frequency, datetime.now(UTC))
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="report.schedule_update",
        target_type="report_schedule",
        target_id=sched.id,
        details={"fields": sorted(changes)},
        ip_address=principal.ip_address,
    )
    db.commit()
    return sched


def delete_schedule(db: Session, principal: Principal, schedule_id: uuid.UUID) -> None:
    sched = get_schedule(db, principal, schedule_id)
    _check_type(principal, sched.report_type)
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="report.schedule_delete",
        target_type="report_schedule",
        target_id=sched.id,
        details={"name": sched.name},
        ip_address=principal.ip_address,
    )
    db.delete(sched)
    db.commit()


def run_due_schedules(db: Session, now: datetime | None = None) -> int:
    """Generate reports whose schedule is due. The report covers the period that just ended.
    Schedules run with the data access of the organization (the creator needed the report's
    permissions to create them)."""
    now = now or datetime.now(UTC)
    done = 0
    due = db.scalars(
        select(ReportSchedule)
        .where(ReportSchedule.is_enabled.is_(True), ReportSchedule.next_run_at <= now)
        .order_by(ReportSchedule.next_run_at)
        .limit(20)
    ).all()
    for sched in due:
        run_at = sched.next_run_at
        start, end = previous_period(sched.frequency, run_at)
        report = generate(
            db,
            sched.organization_id,
            sched.report_type,
            sched.format,
            start,
            end,
            None,
            f"schedule '{sched.name}'",
            sched.id,
        )
        sched = db.get(ReportSchedule, sched.id)  # type: ignore[assignment]
        sched.last_run_at = now
        sched.last_error = report.error
        sched.next_run_at = next_run(sched.frequency, max(now, run_at))
        db.commit()
        done += 1
    return done
