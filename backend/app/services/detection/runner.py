"""One detection cycle: evaluate every enabled rule of every active organization, create or
merge alerts, escalate overdue alerts and send notifications."""

from __future__ import annotations

import logging
import smtplib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.search import index_pattern
from app.models import AuditLog, DetectionExecution, DetectionRule, Organization
from app.schemas.detection import parse_definition
from app.services import alerts as alert_service
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.engine import INDICATOR_GROUP_FIELD, Scope, load_indicators, scan
from app.services.detection.rules import seed_default_rules
from app.services.intel import record_hits

# Built-in rules of v0.3.0; markers written then did not list their keys.
PHASE03_KEYS = frozenset({
    "auth-bruteforce-source", "auth-password-spray", "auth-success-after-failures",
    "iam-privileged-group-change", "iam-user-created", "defense-audit-log-cleared",
    "exec-suspicious-command", "priv-sudo-failure", "auth-account-lockout",
    "network-port-scan", "auth-new-source-for-user",
})  # fmt: skip

logger = logging.getLogger("sentinel.detection")


@dataclass
class CycleReport:
    rules_run: int = 0
    rules_failed: int = 0
    alerts_created: int = 0
    alerts_merged: int = 0
    escalated_mails: int = 0


def send_mails(mails: list[tuple[str, str, str]]) -> int:
    """Best-effort e-mail. Disabled unless SENTINEL_SMTP_HOST is set. Returns messages sent."""
    s = get_settings()
    if not s.smtp_host or not mails:
        return 0
    sent = 0
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
            if s.smtp_starttls:
                smtp.starttls()
            if s.smtp_username and s.smtp_password:
                smtp.login(s.smtp_username, s.smtp_password.get_secret_value())
            for to, subject, text in mails:
                msg = EmailMessage()
                msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject[:200]
                msg.set_content(text)
                smtp.send_message(msg)
                sent += 1
    except (OSError, smtplib.SMTPException) as exc:
        logger.warning("e-mail notification failed: %s", exc)
    return sent


def run_rule(
    db: Session, org: Organization, rule: DetectionRule, now: datetime, report: CycleReport
) -> list[tuple[str, str, str]]:
    started = datetime.now(UTC)
    window_end = now - timedelta(seconds=get_settings().detection_settle_seconds)
    window_start = rule.last_checkpoint or (
        window_end - timedelta(hours=get_settings().detection_initial_lookback_hours)
    )
    execution = DetectionExecution(
        organization_id=org.id,
        rule_id=rule.id,
        rule_version=rule.current_version,
        started_at=started,
        finished_at=started,
        window_start=window_start,
        window_end=window_end,
        status="success",
        events_scanned=0,
        matches=0,
        alerts_created=0,
    )
    mails: list[tuple[str, str, str]] = []
    try:
        definition = parse_definition(rule.definition)
        scope = Scope(
            organization_id=str(org.id),
            index=index_pattern(org.slug),
            new_field="event.ingested",
            new_start=window_start,
            new_end=window_end,
        )
        load_indicators(db, definition, scope, now)
        result = scan(definition, scope)
        suppressions = alert_service.active_suppressions(db, org.id, now)
        for match in result.matches:
            if scope.indicators is not None:
                value = match.group[INDICATOR_GROUP_FIELD]
                for family in scope.indicators.values():
                    if value in family:
                        record_hits(db, family[value].ids, match.count, match.last_seen)
            alert, created = alert_service.apply_match(db, rule, match, suppressions, now)
            if created:
                execution.alerts_created += 1
                report.alerts_created += 1
                if alert.status == "new" and alert_service.should_notify(alert.severity):
                    mails += alert_service.alert_notification(db, alert)
            else:
                report.alerts_merged += 1
        execution.events_scanned = result.events_scanned
        execution.matches = len(result.matches)
        rule.last_checkpoint = window_end
        rule.last_run_status, rule.last_error = "success", None
    except Exception as exc:  # one broken rule must not stop the others
        db.rollback()
        logger.exception("rule %s failed", rule.id)
        rule = db.get(DetectionRule, rule.id)  # type: ignore[assignment]
        execution.status, execution.error = "error", str(exc)[:500]
        rule.last_run_status, rule.last_error = "error", str(exc)[:500]
        report.rules_failed += 1
        mails = []
    rule.last_run_at = datetime.now(UTC)
    execution.finished_at = datetime.now(UTC)
    db.add(execution)
    db.commit()
    report.rules_run += 1
    return mails


def ensure_defaults_seeded(db: Session) -> int:
    """Offer each built-in rule to each organization once (also rules added in newer versions).

    Earlier seeding is read from the audit log, so a built-in rule an analyst renamed, changed
    or disabled is never added a second time.
    """
    offered: dict[object, set[str]] = {}
    for org_id, details in db.execute(
        select(AuditLog.organization_id, AuditLog.details).where(
            AuditLog.action == "rule.seed_defaults"
        )
    ).all():
        keys = (details or {}).get("keys")
        offered.setdefault(org_id, set()).update(keys if keys is not None else PHASE03_KEYS)
    all_keys = {r["builtin_key"] for r in DEFAULT_RULES}
    added = 0
    for org in db.scalars(select(Organization).where(Organization.is_active.is_(True))).all():
        missing = all_keys - offered.get(org.id, set())
        if missing:
            added += seed_default_rules(db, org.id, only=missing)
    return added


def run_cycle(
    db: Session, now: datetime | None = None, organization_id: object | None = None
) -> CycleReport:
    now = now or datetime.now(UTC)
    report = CycleReport()
    mails: list[tuple[str, str, str]] = []
    orgs_q = select(Organization).where(Organization.is_active.is_(True))
    if organization_id is not None:
        orgs_q = orgs_q.where(Organization.id == organization_id)
    for org in db.scalars(orgs_q).all():
        rule_ids = db.scalars(
            select(DetectionRule.id)
            .where(DetectionRule.organization_id == org.id, DetectionRule.is_enabled.is_(True))
            .order_by(DetectionRule.name)
        ).all()
        for rule_id in rule_ids:
            rule = db.get(DetectionRule, rule_id)
            if rule is not None:
                mails += run_rule(db, org, rule, now, report)
    mails += alert_service.escalate_overdue(db, now)
    db.commit()
    report.escalated_mails = send_mails(mails)
    return report


def prune_executions(db: Session, keep_days: int = 7) -> int:
    cutoff = datetime.now(UTC) - timedelta(days=keep_days)
    result = db.execute(delete(DetectionExecution).where(DetectionExecution.started_at < cutoff))
    db.commit()
    return result.rowcount or 0
