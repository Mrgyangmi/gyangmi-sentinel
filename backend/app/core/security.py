"""Security primitives: password hashing, policy, tokens and TOTP."""

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import get_settings

_password_hash = PasswordHash((Argon2Hasher(),))

# Pre-computed hash used to keep timing similar when the user does not exist.
_DUMMY_HASH = _password_hash.hash("dummy-password-for-timing-equalization")


def utcnow() -> datetime:
    return datetime.now(UTC)


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if password_hash is None:
        _password_hash.verify(password, _DUMMY_HASH)
        return False
    return _password_hash.verify(password, password_hash)


def password_policy_errors(password: str, email: str | None = None) -> list[str]:
    """Return human-readable policy violations (empty list means the password is accepted)."""
    settings = get_settings()
    errors: list[str] = []
    if len(password) < settings.password_min_length:
        errors.append(f"must be at least {settings.password_min_length} characters")
    if len(password) > 128:
        errors.append("must be at most 128 characters")
    if not re.search(r"[a-z]", password):
        errors.append("must contain a lower-case letter")
    if not re.search(r"[A-Z]", password):
        errors.append("must contain an upper-case letter")
    if not re.search(r"\d", password):
        errors.append("must contain a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("must contain a symbol")
    if email and password.lower() == email.lower():
        errors.append("must not equal the email address")
    return errors


def hash_token(token: str) -> str:
    """SHA-256 for opaque tokens (refresh, enrollment). They are random, so no salt needed."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_opaque_token() -> str:
    return secrets.token_urlsafe(48)


@dataclass(frozen=True)
class AccessTokenClaims:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    session_id: uuid.UUID


def create_access_token(claims: AccessTokenClaims) -> tuple[str, int]:
    settings = get_settings()
    now = utcnow()
    ttl = timedelta(minutes=settings.access_token_ttl_minutes)
    payload = {
        "sub": str(claims.user_id),
        "org": str(claims.organization_id),
        "sid": str(claims.session_id),
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + ttl).timestamp()),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(
        payload, settings.secret_key.get_secret_value(), algorithm=settings.jwt_algorithm
    )
    return token, int(ttl.total_seconds())


def decode_access_token(token: str) -> AccessTokenClaims:
    """Decode and validate an access token. Raises jwt.PyJWTError on any problem."""
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.secret_key.get_secret_value(),
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "org", "sid", "exp", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    try:
        return AccessTokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            organization_id=uuid.UUID(payload["org"]),
            session_id=uuid.UUID(payload["sid"]),
        )
    except ValueError as exc:
        raise jwt.InvalidTokenError("malformed claims") from exc


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, account: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=get_settings().mfa_issuer)


def verify_totp(secret: str, code: str) -> bool:
    if not code or not code.isdigit() or len(code) != 6:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)
