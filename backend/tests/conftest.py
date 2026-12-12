"""Test fixtures. Tests run against a real PostgreSQL database (no mocks).

Set SENTINEL_TEST_DATABASE_URL to point at a disposable database. The schema is created
by running the real Alembic migrations, and tables are truncated between tests.
"""

import os
from collections.abc import Iterator

import pyotp
import pytest

os.environ["SENTINEL_ENVIRONMENT"] = "test"
os.environ["SENTINEL_DATABASE_URL"] = os.environ.get(
    "SENTINEL_TEST_DATABASE_URL",
    "postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel_test",
)
os.environ.setdefault("SENTINEL_SECRET_KEY", "test-secret-key-that-is-long-enough-0123456789")

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.core.rate_limit import limiter  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services import bootstrap  # noqa: E402

ADMIN_PASSWORD = "Adm1n!Passw0rd-Lab"
USER_PASSWORD = "Us3r!Passw0rd-Lab"
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session", autouse=True)
def migrated_database() -> Iterator[None]:
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(autouse=True)
def clean_tables() -> Iterator[None]:
    limiter.reset()
    yield
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def org_admin():
    """An organization 'lab' with built-in roles and one admin user."""
    with SessionLocal() as db:
        org = bootstrap.create_organization(db, "Lab", "lab")
        admin = bootstrap.create_admin(
            db, org, "admin@lab.example.com", "Lab Admin", ADMIN_PASSWORD
        )
        db.commit()
        return {"org_id": org.id, "slug": org.slug, "admin_id": admin.id}


def login(client: TestClient, email: str, password: str, org: str = "lab", totp=None):
    body = {"organization": org, "email": email, "password": password}
    if totp:
        body["totp_code"] = totp
    return client.post("/api/v1/auth/login", json=body)


def auth_headers(client: TestClient, email: str, password: str, org: str = "lab") -> dict:
    resp = login(client, email, password, org)
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture
def admin_headers(client, org_admin) -> dict:
    return auth_headers(client, "admin@lab.example.com", ADMIN_PASSWORD)


def create_user(client, headers, email: str, roles: list[str], password: str = USER_PASSWORD):
    resp = client.post(
        "/api/v1/users",
        json={"email": email, "full_name": email.split("@")[0], "password": password,
              "roles": roles},
        headers=headers,
    )  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


def current_totp(secret: str) -> str:
    return pyotp.TOTP(secret).now()
