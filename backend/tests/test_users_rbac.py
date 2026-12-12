"""User management, RBAC enforcement, tenant isolation and audit."""

from app.db.session import SessionLocal
from app.services import bootstrap
from tests.conftest import USER_PASSWORD, auth_headers, create_user, login


def test_admin_creates_and_lists_users(client, admin_headers):
    create_user(client, admin_headers, "analyst@lab.example.com", ["analyst"])
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    page = client.get("/api/v1/users?page_size=2", headers=admin_headers).json()
    assert page["total"] == 3
    assert len(page["items"]) == 2
    filtered = client.get("/api/v1/users?role=analyst", headers=admin_headers).json()
    assert [u["email"] for u in filtered["items"]] == ["analyst@lab.example.com"]
    searched = client.get("/api/v1/users?search=VIEW", headers=admin_headers).json()
    assert [u["email"] for u in searched["items"]] == ["viewer@lab.example.com"]
    assert "password_hash" not in str(page)


def test_create_user_validation(client, admin_headers):
    base = {"email": "new@lab.example.com", "full_name": "New", "roles": ["viewer"]}
    weak = client.post("/api/v1/users", headers=admin_headers, json={**base, "password": "abc"})
    assert weak.status_code == 400 and weak.json()["error"] == "weak_password"
    bad_role = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={**base, "password": USER_PASSWORD, "roles": ["root"]},
    )
    assert bad_role.status_code == 400 and bad_role.json()["error"] == "unknown_role"
    create_user(client, admin_headers, "new@lab.example.com", ["viewer"])
    dup = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={**base, "email": "NEW@lab.example.com", "password": USER_PASSWORD},
    )
    assert dup.status_code == 409


def test_viewer_and_analyst_permissions_are_enforced_by_backend(client, admin_headers):
    create_user(client, admin_headers, "analyst@lab.example.com", ["analyst"])
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    analyst = auth_headers(client, "analyst@lab.example.com", USER_PASSWORD)
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)

    for headers in (analyst, viewer):
        assert client.get("/api/v1/users", headers=headers).status_code == 403
        assert client.get("/api/v1/audit-logs", headers=headers).status_code == 403
        resp = client.post("/api/v1/users", headers=headers, json={
            "email": "x@lab.example.com", "full_name": "X", "password": USER_PASSWORD,
            "roles": ["admin"]})  # fmt: skip
        assert resp.status_code == 403
        assert resp.json()["error"] == "forbidden"

    assert client.get("/api/v1/roles", headers=analyst).status_code == 200
    assert client.get("/api/v1/roles", headers=viewer).status_code == 403


def test_role_change_takes_effect_immediately(client, admin_headers):
    user = create_user(client, admin_headers, "promote@lab.example.com", ["viewer"])
    viewer = auth_headers(client, "promote@lab.example.com", USER_PASSWORD)
    resp = client.patch(
        f"/api/v1/users/{user['id']}", headers=admin_headers, json={"roles": ["admin"]}
    )
    assert resp.status_code == 200 and resp.json()["roles"] == ["admin"]
    # Old token is revoked; the user must log in again to receive new permissions.
    assert client.get("/api/v1/auth/me", headers=viewer).status_code == 401
    fresh = auth_headers(client, "promote@lab.example.com", USER_PASSWORD)
    assert client.get("/api/v1/users", headers=fresh).status_code == 200


def test_deactivation_revokes_access_and_blocks_login(client, admin_headers):
    user = create_user(client, admin_headers, "leaver@lab.example.com", ["analyst"])
    headers = auth_headers(client, "leaver@lab.example.com", USER_PASSWORD)
    resp = client.patch(
        f"/api/v1/users/{user['id']}", headers=admin_headers, json={"is_active": False}
    )
    assert resp.status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert login(client, "leaver@lab.example.com", USER_PASSWORD).status_code == 401


def test_cannot_remove_last_admin_or_deactivate_self(client, admin_headers, org_admin):
    admin_id = org_admin["admin_id"]
    self_off = client.patch(
        f"/api/v1/users/{admin_id}", headers=admin_headers, json={"is_active": False}
    )
    assert self_off.status_code == 400
    demote = client.patch(
        f"/api/v1/users/{admin_id}", headers=admin_headers, json={"roles": ["viewer"]}
    )
    assert demote.status_code == 400 and demote.json()["error"] == "last_admin"
    me = client.get("/api/v1/auth/me", headers=admin_headers).json()
    assert me["roles"] == ["admin"]


def test_revoke_sessions_and_session_listing(client, admin_headers):
    user = create_user(client, admin_headers, "s@lab.example.com", ["viewer"])
    headers = auth_headers(client, "s@lab.example.com", USER_PASSWORD)
    sessions = client.get(f"/api/v1/users/{user['id']}/sessions", headers=admin_headers).json()
    assert len(sessions) == 1 and sessions[0]["revoked_at"] is None
    resp = client.delete(f"/api/v1/users/{user['id']}/sessions", headers=admin_headers)
    assert resp.status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_unlock_user(client, admin_headers):
    user = create_user(client, admin_headers, "locked@lab.example.com", ["viewer"])
    for _ in range(5):
        login(client, "locked@lab.example.com", "Wrong!Password1")
    assert (
        login(client, "locked@lab.example.com", USER_PASSWORD).json()["error"] == "account_locked"
    )
    unlock = client.post(f"/api/v1/users/{user['id']}/unlock", headers=admin_headers)
    assert unlock.status_code == 200 and unlock.json()["locked_until"] is None
    assert login(client, "locked@lab.example.com", USER_PASSWORD).status_code == 200


def test_tenant_isolation(client, admin_headers):
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        other_admin = bootstrap.create_admin(
            db, other, "admin@other.example.com", "Other", USER_PASSWORD
        )
        db.commit()
        other_admin_id = other_admin.id
    other_headers = auth_headers(client, "admin@other.example.com", USER_PASSWORD, org="other")

    lab_users = client.get("/api/v1/users", headers=admin_headers).json()["items"]
    assert all(u["email"].endswith("@lab.example.com") for u in lab_users)
    other_users = client.get("/api/v1/users", headers=other_headers).json()["items"]
    assert [u["email"] for u in other_users] == ["admin@other.example.com"]

    # Direct access to another organization's records looks exactly like "not found".
    assert client.get(f"/api/v1/users/{other_admin_id}", headers=admin_headers).status_code == 404
    patch = client.patch(
        f"/api/v1/users/{other_admin_id}", headers=admin_headers, json={"is_active": False}
    )
    assert patch.status_code == 404
    revoke = client.delete(f"/api/v1/users/{other_admin_id}/sessions", headers=admin_headers)
    assert revoke.status_code == 404
    assert client.get("/api/v1/auth/me", headers=other_headers).status_code == 200


def test_audit_log_and_login_history(client, admin_headers):
    create_user(client, admin_headers, "audited@lab.example.com", ["viewer"])
    login(client, "audited@lab.example.com", "Wrong!Password1")
    logs = client.get("/api/v1/audit-logs?action=user.create", headers=admin_headers).json()
    assert logs["total"] == 1
    entry = logs["items"][0]
    assert entry["details"]["email"] == "audited@lab.example.com"
    assert "password" not in entry["details"]

    history = client.get("/api/v1/users/login-history", headers=admin_headers).json()
    reasons = [(h["email"], h["success"], h["failure_reason"]) for h in history["items"]]
    assert ("audited@lab.example.com", False, "invalid_credentials") in reasons
    assert ("admin@lab.example.com", True, None) in reasons


def test_pagination_bounds(client, admin_headers):
    assert client.get("/api/v1/users?page_size=500", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/users?page=0", headers=admin_headers).status_code == 422
