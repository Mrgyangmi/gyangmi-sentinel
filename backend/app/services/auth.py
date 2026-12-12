"""Authentication: login, token refresh, logout, MFA and password changes."""

import uuid
from dataclasses import dataclass
from datetime import timedelta

from fastapi import status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core import security
from app.core.config import get_settings
from app.core.errors import AppError, bad_request, unauthorized
from app.models import LoginHistory, Organization, User, UserSession
from app.services import audit
from app.services.principal import Principal

GENERIC_LOGIN_ERROR = "Invalid organization, email or password"


@dataclass(frozen=True)
class ClientInfo:
    ip_address: str | None
    user_agent: str | None


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


def _log_attempt(
    db: Session,
    *,
    email: str,
    success: bool,
    client: ClientInfo,
    org_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    reason: str | None = None,
) -> None:
    db.add(
        LoginHistory(
            organization_id=org_id,
            user_id=user_id,
            email=email,
            success=success,
            failure_reason=reason,
            ip_address=client.ip_address,
            user_agent=(client.user_agent or "")[:512] or None,
        )
    )


def _issue_tokens(db: Session, user: User, client: ClientInfo) -> TokenPair:
    settings = get_settings()
    refresh = security.new_opaque_token()
    session = UserSession(
        organization_id=user.organization_id,
        user_id=user.id,
        refresh_token_hash=security.hash_token(refresh),
        ip_address=client.ip_address,
        user_agent=(client.user_agent or "")[:512] or None,
        expires_at=security.utcnow() + timedelta(days=settings.refresh_token_ttl_days),
    )
    db.add(session)
    db.flush()
    access, ttl = security.create_access_token(
        security.AccessTokenClaims(user.id, user.organization_id, session.id)
    )
    return TokenPair(access, refresh, ttl)


def _register_failure(db: Session, user: User, client: ClientInfo) -> None:
    """Count a failed attempt and apply a temporary lockout at the threshold."""
    settings = get_settings()
    user.failed_login_count += 1
    if user.failed_login_count >= settings.max_failed_logins:
        user.locked_until = security.utcnow() + timedelta(minutes=settings.lockout_minutes)
        user.failed_login_count = 0
        audit.record(
            db,
            organization_id=user.organization_id,
            action="auth.account_locked",
            target_type="user",
            target_id=user.id,
            ip_address=client.ip_address,
        )


def login(
    db: Session,
    *,
    organization_slug: str,
    email: str,
    password: str,
    totp_code: str | None,
    client: ClientInfo,
) -> TokenPair:
    email = email.lower()
    org = db.scalar(
        select(Organization).where(
            Organization.slug == organization_slug, Organization.is_active.is_(True)
        )
    )
    user = (
        db.scalar(select(User).where(User.organization_id == org.id, User.email == email))
        if org
        else None
    )

    def fail(reason: str, message: str = GENERIC_LOGIN_ERROR, error: str = "invalid_credentials"):
        _log_attempt(
            db,
            email=email,
            success=False,
            client=client,
            org_id=org.id if org else None,
            user_id=user.id if user else None,
            reason=reason,
        )
        db.commit()
        raise AppError(status.HTTP_401_UNAUTHORIZED, error, message)

    now = security.utcnow()
    if user and user.locked_until and user.locked_until > now:
        security.verify_password(password, None)  # keep timing uniform
        fail("locked", "Account temporarily locked. Try again later.", "account_locked")

    if not security.verify_password(password, user.password_hash if user else None) or not user:
        if user:
            _register_failure(db, user, client)
        fail("invalid_credentials")

    if not user.is_active:
        fail("inactive")

    if user.mfa_enabled:
        if not totp_code:
            # Password was correct: tell the client to ask for the code. Not counted as failure.
            _log_attempt(
                db, email=email, success=False, client=client,
                org_id=org.id, user_id=user.id, reason="mfa_required",
            )  # fmt: skip
            db.commit()
            raise AppError(
                status.HTTP_401_UNAUTHORIZED, "mfa_required", "Multi-factor code required"
            )
        if not security.verify_totp(user.mfa_secret or "", totp_code):
            _register_failure(db, user, client)
            fail("mfa_invalid", "Invalid multi-factor code", "mfa_invalid")

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    tokens = _issue_tokens(db, user, client)
    _log_attempt(db, email=email, success=True, client=client, org_id=org.id, user_id=user.id)
    audit.record(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="auth.login",
        target_type="user",
        target_id=user.id,
        ip_address=client.ip_address,
    )
    db.commit()
    return tokens


def refresh(db: Session, *, refresh_token: str, client: ClientInfo) -> TokenPair:
    """Rotate a refresh token. Reuse of an old token revokes all of the user's sessions."""
    token_hash = security.hash_token(refresh_token)
    session = db.scalar(
        select(UserSession).where(UserSession.refresh_token_hash == token_hash).with_for_update()
    )
    now = security.utcnow()
    if session is None:
        raise unauthorized("Invalid refresh token")
    if session.revoked_at is not None:
        # Possible token theft: a rotated or revoked token was presented again.
        _revoke_all(db, session.user_id)
        audit.record(
            db,
            organization_id=session.organization_id,
            action="auth.refresh_token_reuse",
            target_type="user",
            target_id=session.user_id,
            ip_address=client.ip_address,
        )
        db.commit()
        raise unauthorized("Invalid refresh token")
    user = db.get(User, session.user_id)
    if session.expires_at <= now or user is None or not user.is_active:
        session.revoked_at = now
        db.commit()
        raise unauthorized("Session expired")

    session.revoked_at = now
    tokens = _issue_tokens(db, user, client)
    db.commit()
    return tokens


def _revoke_all(db: Session, user_id: uuid.UUID, except_session: uuid.UUID | None = None) -> None:
    stmt = update(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
    )
    if except_session is not None:
        stmt = stmt.where(UserSession.id != except_session)
    db.execute(stmt.values(revoked_at=security.utcnow()))


def revoke_all_sessions(db: Session, user_id: uuid.UUID) -> None:
    _revoke_all(db, user_id)


def logout(db: Session, principal: Principal) -> None:
    session = db.get(UserSession, principal.session_id)
    if session and session.revoked_at is None:
        session.revoked_at = security.utcnow()
    audit.record(
        db,
        organization_id=principal.organization_id,
        actor_user_id=principal.user_id,
        action="auth.logout",
        target_type="session",
        target_id=principal.session_id,
        ip_address=principal.ip_address,
    )
    db.commit()


def mfa_setup(db: Session, user: User) -> tuple[str, str]:
    if user.mfa_enabled:
        raise bad_request("MFA is already enabled", "mfa_already_enabled")
    secret = security.new_totp_secret()
    user.mfa_secret = secret
    db.commit()
    return secret, security.totp_provisioning_uri(secret, user.email)


def mfa_enable(db: Session, user: User, code: str, principal: Principal) -> None:
    if user.mfa_enabled:
        raise bad_request("MFA is already enabled", "mfa_already_enabled")
    if not user.mfa_secret:
        raise bad_request("Call MFA setup first", "mfa_not_setup")
    if not security.verify_totp(user.mfa_secret, code):
        raise bad_request("Invalid multi-factor code", "mfa_invalid")
    user.mfa_enabled = True
    audit.record(
        db, organization_id=user.organization_id, actor_user_id=user.id,
        action="auth.mfa_enabled", target_type="user", target_id=user.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()


def mfa_disable(db: Session, user: User, password: str, code: str, principal: Principal) -> None:
    if not user.mfa_enabled:
        raise bad_request("MFA is not enabled", "mfa_not_enabled")
    if not security.verify_password(password, user.password_hash) or not security.verify_totp(
        user.mfa_secret or "", code
    ):
        raise bad_request("Invalid password or multi-factor code", "mfa_invalid")
    user.mfa_enabled = False
    user.mfa_secret = None
    audit.record(
        db, organization_id=user.organization_id, actor_user_id=user.id,
        action="auth.mfa_disabled", target_type="user", target_id=user.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()


def change_password(db: Session, user: User, current: str, new: str, principal: Principal) -> None:
    if not security.verify_password(current, user.password_hash):
        raise bad_request("Current password is incorrect", "invalid_credentials")
    errors = security.password_policy_errors(new, user.email)
    if errors:
        raise bad_request("Password " + "; ".join(errors), "weak_password")
    if security.verify_password(new, user.password_hash):
        raise bad_request("New password must differ from the current one", "weak_password")
    user.password_hash = security.hash_password(new)
    user.password_changed_at = security.utcnow()
    _revoke_all(db, user.id, except_session=principal.session_id)
    audit.record(
        db, organization_id=user.organization_id, actor_user_id=user.id,
        action="auth.password_changed", target_type="user", target_id=user.id,
        ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()
