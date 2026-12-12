"""Security Overview against real PostgreSQL and Elasticsearch. Events are synthetic test data
from documentation IP ranges, timestamped relative to now."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text, update

from app.db.session import SessionLocal
from app.models import Alert, DetectionRule, LogSource
from app.services import bootstrap
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.rules import seed_default_rules
from app.services.detection.runner import run_cycle
from tests.conftest import ADMIN_PASSWORD, USER_PASSWORD, auth_headers, create_source, create_user
from tests.conftest import ingest as ship

URL = "/api/v1/dashboard/overview"
N_RULES = len(DEFAULT_RULES)


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


def ssh(ip: str, user: str, at: datetime, ok: bool = False) -> dict:
    word = "Accepted" if ok else "Failed"
    return {
        "message": f"Dec 12 10:00:00 lab-web-01 sshd[1]: {word} password for {user} from {ip} "
        "port 40000 ssh2",
        "timestamp": at.astimezone(UTC).isoformat(),
        "labels": {"synthetic": "true"},
    }


def brute_force_scenario(client, headers, org_id, ip="198.51.100.10") -> dict:
    """Six failures and one success from one address in the last few minutes, then a cycle."""
    now = datetime.now(UTC)
    source = create_source(client, headers)
    events = [ssh(ip, "admin", now - timedelta(minutes=3, seconds=-i * 10)) for i in range(6)]
    events.append(ssh("192.0.2.5", "alice", now - timedelta(minutes=1), ok=True))
    assert ship(client, source["api_key"], events).status_code == 202
    with SessionLocal() as db:
        seed_default_rules(db, org_id)
        run_cycle(db, organization_id=org_id)
    return source


def test_requires_sign_in(client):
    assert client.get(URL).status_code == 401


def test_rejects_unknown_range(client, admin_headers):
    assert client.get(URL, params={"range": "1y"}, headers=admin_headers).status_code == 422


def test_empty_organization(client, admin_headers, es):
    resp = client.get(URL, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["range"] == "24h" and body["interval"] == "1h"
    assert body["events"]["total"] == 0 and body["events"]["recent"] == []
    assert body["alerts"]["created"] == 0
    assert body["alerts"]["mean_seconds_to_acknowledge"] is None
    assert sum(sum(b[s] for s in ("critical", "high", "medium", "low"))
               for b in body["alerts"]["histogram"]) == 0  # fmt: skip
    assert 24 <= len(body["alerts"]["histogram"]) <= 25
    assert body["rules"] == {"total": 0, "enabled": 0, "failing": 0, "never_run": 0,
                             "failing_rules": []}  # fmt: skip
    assert body["collection"]["sources_total"] == 0
    checks = body["system"]["checks"]
    assert checks["database"] == "ok" and checks["elasticsearch"] == "ok"
    assert checks["detection_worker"] == "never_run"
    assert body["unavailable"] == []


def test_overview_reflects_real_activity(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    brute_force_scenario(client, admin_headers, org)

    alerts = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    brute = next(a for a in alerts if a["title"].startswith("Repeated authentication failures"))
    assert client.post(f"/api/v1/alerts/{brute['id']}/acknowledge", headers=admin_headers,
                       json={}).status_code == 200  # fmt: skip
    assert client.post(f"/api/v1/alerts/{brute['id']}/resolve", headers=admin_headers,
                       json={"resolution": "true_positive", "comment": "lab test"}
                       ).status_code == 200  # fmt: skip

    body = client.get(URL, headers=admin_headers).json()
    ev = body["events"]
    assert ev["total"] == 7 and ev["previous_total"] == 0 and ev["failures"] == 6
    assert ev["top_source_ips"]["198.51.100.10"] == 6
    assert ev["by_dataset"] == {"linux_auth": 7}
    assert len(ev["recent"]) == 6
    assert sum(b["count"] for b in ev["histogram"]) == 7

    al = body["alerts"]
    assert al["created"] == len(alerts) >= 1
    assert sum(sum(b[s] for s in ("critical", "high", "medium", "low"))
               for b in al["histogram"]) == al["created"]  # fmt: skip
    assert al["created_by_severity"]["high"] >= 1
    assert al["by_status"]["resolved"] == 1
    assert al["mean_seconds_to_acknowledge"] is not None
    assert al["mean_seconds_to_resolve"] is not None
    names = [r["name"] for r in al["top_rules"]]
    assert "Repeated authentication failures from one source" in names
    assert all(r["id"] != brute["id"] for r in al["recent"])  # resolved: not open

    assert body["rules"]["total"] == N_RULES and body["rules"]["enabled"] == N_RULES
    assert body["rules"]["failing"] == 0 and body["rules"]["never_run"] == 0
    col = body["collection"]
    assert col["sources_active"] == 1 and col["sources_silent"] == 0
    assert col["accepted"] == 7 and col["failed"] == 0
    assert body["system"]["checks"]["detection_worker"] == "ok"
    assert body["system"]["worker_last_run_at"] is not None

    week = client.get(URL, params={"range": "7d"}, headers=admin_headers).json()
    assert week["interval"] == "6h" and week["events"]["total"] == 7
    month = client.get(URL, params={"range": "30d"}, headers=admin_headers).json()
    assert month["interval"] == "1d" and 30 <= len(month["alerts"]["histogram"]) <= 31


def test_sections_follow_permissions(client, admin_headers, org_admin, es):
    brute_force_scenario(client, admin_headers, org_admin["org_id"])
    # A user whose roles were all removed directly in the database (the API requires one role).
    user = create_user(client, admin_headers, "nobody@lab.example.com", roles=["viewer"])
    with SessionLocal() as db:
        db.execute(text("DELETE FROM user_roles WHERE user_id = :u"), {"u": user["id"]})
        db.commit()
    nobody = auth_headers(client, "nobody@lab.example.com", USER_PASSWORD)
    body = client.get(URL, headers=nobody).json()
    assert body["events"] is None and body["alerts"] is None
    assert body["rules"] is None and body["collection"] is None
    assert body["system"]["checks"]["database"] == "ok"

    create_user(client, admin_headers, "viewer@lab.example.com", roles=["viewer"])
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    body = client.get(URL, headers=viewer).json()
    assert body["events"]["total"] == 7 and body["alerts"]["created"] >= 1
    assert body["rules"]["total"] == N_RULES and body["collection"]["sources_total"] == 1


def test_tenant_isolation(client, admin_headers, org_admin, es):
    brute_force_scenario(client, admin_headers, org_admin["org_id"])
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other_h = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    body = client.get(URL, headers=other_h).json()
    assert body["events"]["total"] == 0 and body["alerts"]["created"] == 0
    assert body["alerts"]["recent"] == [] and body["collection"]["sources_total"] == 0
    assert body["rules"]["total"] == 0
    assert body["system"]["checks"]["detection_worker"] == "never_run"


def test_silent_sources_and_failing_rules(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    source = brute_force_scenario(client, admin_headers, org)
    create_source(client, admin_headers, name="never sent", source_type="linux_syslog")
    with SessionLocal() as db:
        db.execute(update(LogSource).where(LogSource.id == source["id"])
                   .values(last_seen_at=datetime.now(UTC) - timedelta(days=2)))  # fmt: skip
        rule = db.scalars(select(DetectionRule).where(DetectionRule.organization_id == org)).first()
        rule.last_run_status, rule.last_error = "error", "search failed: test"
        db.commit()
        rule_name = rule.name
    body = client.get(URL, headers=admin_headers).json()
    col = body["collection"]
    assert col["sources_active"] == 2 and col["sources_silent"] == 2
    assert {s["name"] for s in col["silent_sources"]} == {"lab-web-01 auth", "never sent"}
    assert body["rules"]["failing"] == 1
    assert body["rules"]["failing_rules"][0]["name"] == rule_name
    assert body["rules"]["failing_rules"][0]["error"] == "search failed: test"


def test_stale_worker_is_reported(client, admin_headers, org_admin, es):
    brute_force_scenario(client, admin_headers, org_admin["org_id"])
    from app.models import DetectionExecution

    with SessionLocal() as db:
        db.execute(update(DetectionExecution)
                   .values(started_at=datetime.now(UTC) - timedelta(hours=1)))  # fmt: skip
        db.commit()
    body = client.get(URL, headers=admin_headers).json()
    assert body["system"]["checks"]["detection_worker"] == "stale"


def test_event_store_failure_keeps_other_sections(client, admin_headers, org_admin, monkeypatch):
    from app.services import events as event_service

    def broken(*_args, **_kwargs):
        raise RuntimeError("search down")

    monkeypatch.setattr(event_service, "event_stats", broken)
    with SessionLocal() as db:
        seed_default_rules(db, org_admin["org_id"])
    body = client.get(URL, headers=admin_headers).json()
    assert body["events"] is None and body["unavailable"] == ["events"]
    assert body["rules"]["total"] == N_RULES and body["alerts"]["created"] == 0


def test_alert_counts_use_creation_time(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    brute_force_scenario(client, admin_headers, org)
    with SessionLocal() as db:
        db.execute(update(Alert).where(Alert.organization_id == org)
                   .values(created_at=datetime.now(UTC) - timedelta(days=3)))  # fmt: skip
        db.commit()
    day = client.get(URL, headers=admin_headers).json()["alerts"]
    assert day["created"] == 0
    assert sum(day["open_by_severity"].values()) >= 1  # still open, whatever its age
    week = client.get(URL, params={"range": "7d"}, headers=admin_headers).json()["alerts"]
    assert week["created"] >= 1
