"""Authentication flows against the real API and database."""

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import AuditLog, LoginHistory
from tests.conftest import ADMIN_PASSWORD, current_totp, login


def test_login_success_returns_tokens_and_records_history(client, org_admin):
    resp = login(client, "admin@lab.example.com", ADMIN_PASSWORD)
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900
    assert body["access_token"] and body["refresh_token"]
    with SessionLocal() as db:
        history = db.scalars(select(LoginHistory)).all()
        assert [h.success for h in history] == [True]
        assert db.scalar(select(AuditLog).where(AuditLog.action == "auth.login"))


def test_login_email_is_case_insensitive(client, org_admin):
    assert login(client, "ADMIN@Lab.Example.com", ADMIN_PASSWORD).status_code == 200


def test_login_failures_use_generic_message(client, org_admin):
    wrong_pw = login(client, "admin@lab.example.com", "Wrong!Password1")
    unknown = login(client, "nobody@lab.example.com", "Wrong!Password1")
    wrong_org = login(client, "admin@lab.example.com", ADMIN_PASSWORD, org="other")
    for resp in (wrong_pw, unknown, wrong_org):
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_credentials"
    assert wrong_pw.json()["message"] == unknown.json()["message"]


def test_validation_errors_do_not_echo_password(client, org_admin):
    resp = client.post(
        "/api/v1/auth/login",
        json={"organization": "lab", "email": "not-an-email", "password": "SecretValue!1"},
    )
    assert resp.status_code == 422
    assert "SecretValue" not in resp.text


def test_unknown_fields_are_rejected(client, org_admin):
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "organization": "lab",
            "email": "admin@lab.example.com",
            "password": "x",
            "role": "admin",
        },
    )
    assert resp.status_code == 422


def test_account_locks_after_repeated_failures(client, org_admin):
    for _ in range(5):
        assert login(client, "admin@lab.example.com", "Wrong!Password1").status_code == 401
    locked = login(client, "admin@lab.example.com", ADMIN_PASSWORD)
    assert locked.status_code == 401
    assert locked.json()["error"] == "account_locked"


def test_rate_limit_on_login(client, org_admin):
    codes = [login(client, "x@lab.example.com", "Wrong!Password1").status_code for _ in range(11)]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


def test_protected_endpoint_requires_token(client, org_admin):
    assert client.get("/api/v1/auth/me").status_code == 401
    bad = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert bad.status_code == 401


def test_me_returns_roles_and_permissions(client, admin_headers):
    me = client.get("/api/v1/auth/me", headers=admin_headers).json()
    assert me["email"] == "admin@lab.example.com"
    assert me["roles"] == ["admin"]
    assert "users:write" in me["permissions"]


def test_refresh_rotates_and_detects_reuse(client, org_admin):
    tokens = login(client, "admin@lab.example.com", ADMIN_PASSWORD).json()
    first = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert first.status_code == 200
    new_tokens = first.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Re-using the old refresh token is treated as theft: all sessions are revoked.
    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert reuse.status_code == 401
    headers = {"Authorization": f"Bearer {new_tokens['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_logout_revokes_access_token(client, admin_headers):
    assert client.post("/api/v1/auth/logout", headers=admin_headers).status_code == 204
    assert client.get("/api/v1/auth/me", headers=admin_headers).status_code == 401


def test_change_password_revokes_other_sessions(client, org_admin):
    s1 = login(client, "admin@lab.example.com", ADMIN_PASSWORD).json()
    s2 = login(client, "admin@lab.example.com", ADMIN_PASSWORD).json()
    h1 = {"Authorization": f"Bearer {s1['access_token']}"}
    h2 = {"Authorization": f"Bearer {s2['access_token']}"}

    weak = client.post(
        "/api/v1/auth/password",
        headers=h1,
        json={"current_password": ADMIN_PASSWORD, "new_password": "weak"},
    )
    assert weak.status_code == 400 and weak.json()["error"] == "weak_password"

    ok = client.post(
        "/api/v1/auth/password",
        headers=h1,
        json={"current_password": ADMIN_PASSWORD, "new_password": "N3w!Passw0rd-Lab"},
    )
    assert ok.status_code == 204
    assert client.get("/api/v1/auth/me", headers=h1).status_code == 200
    assert client.get("/api/v1/auth/me", headers=h2).status_code == 401
    assert login(client, "admin@lab.example.com", "N3w!Passw0rd-Lab").status_code == 200


def test_mfa_enrollment_login_and_disable(client, admin_headers):
    setup = client.post("/api/v1/auth/mfa/setup", headers=admin_headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["provisioning_uri"].startswith("otpauth://totp/")

    bad = client.post("/api/v1/auth/mfa/enable", headers=admin_headers, json={"code": "000000"})
    assert bad.status_code == 400
    ok = client.post(
        "/api/v1/auth/mfa/enable", headers=admin_headers, json={"code": current_totp(secret)}
    )
    assert ok.status_code == 204

    no_code = login(client, "admin@lab.example.com", ADMIN_PASSWORD)
    assert no_code.status_code == 401 and no_code.json()["error"] == "mfa_required"
    wrong = login(client, "admin@lab.example.com", ADMIN_PASSWORD, totp="000000")
    assert wrong.status_code == 401 and wrong.json()["error"] == "mfa_invalid"
    good = login(client, "admin@lab.example.com", ADMIN_PASSWORD, totp=current_totp(secret))
    assert good.status_code == 200

    # A second setup call must not overwrite an enabled secret.
    assert client.post("/api/v1/auth/mfa/setup", headers=admin_headers).status_code == 400

    disable = client.post(
        "/api/v1/auth/mfa/disable",
        headers=admin_headers,
        json={"password": ADMIN_PASSWORD, "code": current_totp(secret)},
    )
    assert disable.status_code == 204
    assert login(client, "admin@lab.example.com", ADMIN_PASSWORD).status_code == 200
