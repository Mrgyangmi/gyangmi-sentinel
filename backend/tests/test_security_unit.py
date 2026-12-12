"""Unit tests for security primitives (no database)."""

import uuid

import jwt
import pyotp
import pytest

from app.core import security
from app.core.permissions import BUILTIN_ROLES, PERMISSIONS
from app.services.audit import redact


def test_password_hash_is_argon2id_and_verifies():
    hashed = security.hash_password("S0me!Password-x")
    assert hashed.startswith("$argon2id$")
    assert security.verify_password("S0me!Password-x", hashed)
    assert not security.verify_password("wrong", hashed)


def test_verify_password_with_missing_hash_returns_false():
    assert security.verify_password("anything", None) is False


@pytest.mark.parametrize(
    ("password", "fragment"),
    [
        ("Short1!", "at least"),
        ("alllowercase1!xx", "upper-case"),
        ("ALLUPPERCASE1!XX", "lower-case"),
        ("NoDigitsHere!!xx", "digit"),
        ("NoSymbols1234xxX", "symbol"),
    ],
)
def test_password_policy_rejects_weak_passwords(password, fragment):
    errors = security.password_policy_errors(password)
    assert any(fragment in e for e in errors)


def test_password_policy_rejects_email_as_password():
    email = "Admin1!@lab.example.com"
    assert any("email" in e for e in security.password_policy_errors(email, email))


def test_password_policy_accepts_strong_password():
    assert security.password_policy_errors("Str0ng!Passphrase") == []


def test_access_token_roundtrip():
    claims = security.AccessTokenClaims(uuid.uuid4(), uuid.uuid4(), uuid.uuid4())
    token, ttl = security.create_access_token(claims)
    assert ttl == 15 * 60
    assert security.decode_access_token(token) == claims


def test_access_token_rejects_tampering_and_wrong_key():
    claims = security.AccessTokenClaims(uuid.uuid4(), uuid.uuid4(), uuid.uuid4())
    token, _ = security.create_access_token(claims)
    forged = jwt.encode(
        {"sub": str(uuid.uuid4()), "org": str(uuid.uuid4()), "sid": str(uuid.uuid4()),
         "type": "access", "exp": 9999999999},
        "attacker-key-attacker-key-attacker-key", algorithm="HS256",
    )  # fmt: skip
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(forged)
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"))


def test_access_token_rejects_none_algorithm():
    unsigned = jwt.encode(
        {"sub": str(uuid.uuid4()), "org": str(uuid.uuid4()), "sid": str(uuid.uuid4()),
         "type": "access", "exp": 9999999999},
        None, algorithm="none",
    )  # fmt: skip
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(unsigned)


def test_totp_verification():
    secret = security.new_totp_secret()
    assert security.verify_totp(secret, pyotp.TOTP(secret).now())
    assert not security.verify_totp(secret, "abcdef")
    assert not security.verify_totp(secret, "")


def test_token_hash_is_deterministic_sha256():
    assert security.hash_token("abc") == security.hash_token("abc")
    assert len(security.hash_token("abc")) == 64


def test_redaction_masks_sensitive_keys_recursively():
    out = redact({"email": "a@b.c", "password": "x", "nested": {"refresh_token": "y"}})
    assert out == {"email": "a@b.c", "password": "[REDACTED]",
                   "nested": {"refresh_token": "[REDACTED]"}}  # fmt: skip


def test_builtin_roles_reference_known_permissions():
    for _, (_, codes) in BUILTIN_ROLES.items():
        assert set(codes) <= set(PERMISSIONS)
    assert set(BUILTIN_ROLES["admin"][1]) == set(PERMISSIONS)
    viewer = set(BUILTIN_ROLES["viewer"][1])
    assert all(code.endswith(":read") for code in viewer)
    assert "users:read" not in viewer and "audit:read" not in viewer
