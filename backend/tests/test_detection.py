"""Detection engine, alert lifecycle and rule management against real PostgreSQL and
Elasticsearch. Events are synthetic test data with documentation IP ranges."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select, update

from app.db.session import SessionLocal
from app.models import Alert, DetectionRule, Notification
from app.schemas.detection import parse_definition
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.engine import find_sequence
from app.services.detection.rules import seed_default_rules
from app.services.detection.runner import ensure_defaults_seeded, run_cycle
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    auth_headers,
    create_source,
    create_user,
    ingest,
    sample_events,
)

# ------------------------------------------------------------------ helpers


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    """Tests run a cycle right after ingesting (ingest waits for refresh)."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def ssh_fail(ip: str, user: str, at: datetime) -> dict:
    return {
        "message": f"Dec 12 10:00:00 lab-web-01 sshd[1]: Failed password for {user} from {ip} "
        "port 40000 ssh2",
        "timestamp": iso(at),
        "labels": {"synthetic": "true"},
    }


def ssh_ok(ip: str, user: str, at: datetime) -> dict:
    return {
        "message": f"Dec 12 10:00:00 lab-web-01 sshd[1]: Accepted password for {user} from {ip} "
        "port 40000 ssh2",
        "timestamp": iso(at),
        "labels": {"synthetic": "true"},
    }


def cycle(org_id) -> None:
    with SessionLocal() as db:
        run_cycle(db, organization_id=org_id)


def alerts_by_rule(org_id) -> dict[str, list[Alert]]:
    with SessionLocal() as db:
        rows = db.execute(
            select(DetectionRule.builtin_key, DetectionRule.name, Alert)
            .join(Alert, Alert.rule_id == DetectionRule.id)
            .where(Alert.organization_id == org_id)
        ).all()
    out: dict[str, list[Alert]] = {}
    for key, name, alert in rows:
        out.setdefault(key or name, []).append(alert)
    return out


def create_rule(client, headers, definition, name="Test rule", severity="high", **extra):
    resp = client.post(
        "/api/v1/rules",
        headers=headers,
        json={"name": name, "severity": severity, "definition": definition, **extra},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


BRUTE = {
    "type": "threshold",
    "selection": {"all": [{"field": "event.outcome", "op": "eq", "value": "failure"}]},
    "group_by": ["source.ip"],
    "threshold": 5,
    "window_minutes": 5,
}


# ------------------------------------------------------------------ validation (no ES)


@pytest.mark.parametrize(
    "definition, message",
    [
        ({"type": "match", "selection": {"all": [{"field": "nope", "value": 1}]}}, "unknown field"),
        (
            {
                "type": "match",
                "selection": {"all": [{"field": "user.name", "op": "cidr", "value": "10.0.0.0/8"}]},
            },
            "IP fields",
        ),
        (
            {"type": "match", "selection": {"all": [{"field": "message", "value": "x"}]}},
            "phrase",
        ),
        ({"type": "match", "selection": {}}, "at least one"),
        ({**BRUTE, "threshold": 1}, "greater than or equal to 2"),
        ({**BRUTE, "group_by": ["message"]}, "cannot be used for grouping"),
        (
            {"type": "sequence", "group_by": ["source.ip"], "window_minutes": 5, "steps": []},
            "at least 2",
        ),
        (
            {
                "type": "match",
                "selection": {"all": [{"field": "event.code", "op": "in", "value": "4625"}]},
            },
            "list",
        ),
        (
            {"type": "match", "selection": {"datasets": ["x"]}, "query": {"match_all": {}}},
            "Extra inputs",
        ),
    ],
)
def test_invalid_definitions_are_rejected(definition, message):
    with pytest.raises(ValidationError, match=message):
        parse_definition(definition)


def test_valid_definitions_and_dynamic_fields():
    d = parse_definition(
        {
            "type": "match",
            "selection": {
                "all": [
                    {"field": "labels.env", "value": "lab"},
                    {"field": "source.ip", "op": "cidr", "value": "203.0.113.0/24"},
                ]
            },
        }
    )
    assert d.type == "match"
    with pytest.raises(ValidationError):
        parse_definition(
            {"type": "match", "selection": {"all": [{"field": "labels.a-b", "value": 1}]}}
        )


def test_find_sequence_respects_order_counts_and_window():
    t = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)
    fails = [(t + timedelta(seconds=i), f"f{i}") for i in range(3)]
    ok_late = [(t + timedelta(minutes=20), "s1")]
    ok_soon = [(t + timedelta(minutes=2), "s2")]
    window = timedelta(minutes=15)
    assert find_sequence([fails, ok_late], [3, 1], window) is None
    assert [e[1] for e in find_sequence([fails, ok_soon], [3, 1], window)] == [
        "f0",
        "f1",
        "f2",
        "s2",
    ]
    assert find_sequence([fails, ok_soon], [4, 1], window) is None
    # success before the failures does not count
    assert find_sequence([fails, [(t - timedelta(seconds=5), "s0")]], [3, 1], window) is None


# ------------------------------------------------------------------ built-in rules on samples


def test_default_rules_on_sample_logs(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    linux = create_source(client, admin_headers)
    win = create_source(client, admin_headers, name="lab-win-01", source_type="windows_security")
    assert ingest(client, linux["api_key"], sample_events("linux_auth.log")).status_code == 202
    assert (
        ingest(client, win["api_key"], sample_events("windows_security.ndjson")).status_code == 202
    )
    with SessionLocal() as db:
        assert seed_default_rules(db, org) == len(DEFAULT_RULES)
        assert seed_default_rules(db, org) == 0  # idempotent
        assert ensure_defaults_seeded(db) == 0  # marker found in the audit log

    cycle(org)
    found = alerts_by_rule(org)
    counts = {k: len(v) for k, v in found.items()}
    assert counts == {
        "auth-bruteforce-source": 1,  # 7 failures from 203.0.113.50
        "auth-password-spray": 1,  # admin, root, oracle from 203.0.113.50
        "iam-privileged-group-change": 2,  # backdoor -> sudo, svc_temp -> Administrators
        "iam-user-created": 2,
        "defense-audit-log-cleared": 1,
        "exec-suspicious-command": 1,  # powershell -EncodedCommand
        "priv-sudo-failure": 1,  # bob
    }
    brute = found["auth-bruteforce-source"][0]
    assert brute.group_values == {"source.ip": "203.0.113.50"}
    assert brute.severity == "high" and brute.status == "new" and brute.synthetic
    assert brute.event_count == 7
    spray = found["auth-password-spray"][0]
    assert (
        "3 distinct user.name"
        in client.get(f"/api/v1/alerts/{spray.id}", headers=admin_headers).json()["history"][0][
            "comment"
        ]
    )

    # A second cycle sees no new events: no duplicates.
    cycle(org)
    assert {k: len(v) for k, v in alerts_by_rule(org).items()} == counts

    # Evidence events are readable through the alert.
    events = client.get(f"/api/v1/alerts/{brute.id}/events", headers=admin_headers).json()
    assert len(events["items"]) == 7
    assert all(e["source"]["ip"] == "203.0.113.50" for e in events["items"])

    # Executions are recorded per rule.
    rule_id = brute.rule_id
    execs = client.get(f"/api/v1/rules/{rule_id}/executions", headers=admin_headers).json()
    assert len(execs) == 2 and execs[1]["matches"] == 1 and execs[0]["matches"] == 0


def test_threshold_window_dedup_and_merge(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    create_rule(client, admin_headers, BRUTE, name="Brute force")
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC)
    # 4 failures within 5 minutes, plus 1 that is 10 minutes older: below threshold.
    events = [ssh_fail("198.51.100.9", "root", now - timedelta(minutes=10))]
    events += [ssh_fail("198.51.100.9", "root", now - timedelta(seconds=40 - i)) for i in range(4)]
    ingest(client, key, events)
    cycle(org)
    assert alerts_by_rule(org) == {}

    ingest(client, key, [ssh_fail("198.51.100.9", "admin", now - timedelta(seconds=5))])
    cycle(org)
    [alert] = alerts_by_rule(org)["Brute force"]
    assert alert.event_count == 5 and alert.match_count == 1

    # More failures from the same IP merge into the open alert instead of a new one.
    ingest(
        client,
        key,
        [ssh_fail("198.51.100.9", "admin", now - timedelta(seconds=i)) for i in range(3)],
    )
    cycle(org)
    [alert] = alerts_by_rule(org)["Brute force"]
    assert alert.match_count == 2 and alert.event_count == 8

    # Once resolved, new activity opens a new alert.
    resp = client.post(
        f"/api/v1/alerts/{alert.id}/resolve",
        headers=admin_headers,
        json={"resolution": "true_positive", "comment": "blocked at firewall"},
    )
    assert resp.status_code == 200, resp.text
    ingest(
        client, key, [ssh_fail("198.51.100.9", "x", now + timedelta(seconds=i)) for i in range(5)]
    )
    cycle(org)
    assert len(alerts_by_rule(org)["Brute force"]) == 2


def test_sequence_failures_then_success(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    with SessionLocal() as db:
        seed_default_rules(db, org)
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC) - timedelta(minutes=3)
    events = [ssh_fail("192.0.2.200", "dave", now + timedelta(seconds=i)) for i in range(3)]
    events.append(ssh_ok("192.0.2.200", "dave", now + timedelta(minutes=1)))
    # Another IP: success first, failures after -> no sequence.
    events.append(ssh_ok("192.0.2.201", "erin", now))
    events += [ssh_fail("192.0.2.201", "erin", now + timedelta(seconds=10 + i)) for i in range(3)]
    ingest(client, key, events)
    cycle(org)
    seq = alerts_by_rule(org)["auth-success-after-failures"]
    assert len(seq) == 1
    assert seq[0].group_values == {"source.ip": "192.0.2.200"}
    assert seq[0].severity == "critical" and seq[0].event_count == 4


def test_new_value_rule(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    create_rule(
        client,
        admin_headers,
        {
            "type": "new_value",
            "selection": {"all": [{"field": "event.outcome", "op": "eq", "value": "success"}]},
            "entity_field": "user.name",
            "value_field": "source.ip",
            "min_history_events": 3,
        },
        name="New source",
        severity="low",
    )
    key = create_source(client, admin_headers)["api_key"]
    base = datetime.now(UTC) - timedelta(days=2)
    ingest(
        client, key, [ssh_ok("192.0.2.10", "frank", base + timedelta(hours=i)) for i in range(3)]
    )
    cycle(org)  # first cycle: history only (frank had no earlier baseline yet)
    assert alerts_by_rule(org) == {}
    now = datetime.now(UTC)
    ingest(client, key, [ssh_ok("192.0.2.10", "frank", now), ssh_ok("198.51.100.66", "frank", now)])
    cycle(org)
    [alert] = alerts_by_rule(org)["New source"]
    assert alert.group_values == {"user.name": "frank", "source.ip": "198.51.100.66"}


def test_suppression_marks_alert_suppressed_without_notification(
    client, admin_headers, org_admin, es
):
    org = org_admin["org_id"]
    rule = create_rule(client, admin_headers, BRUTE, name="Brute force")
    resp = client.post(
        "/api/v1/suppressions",
        headers=admin_headers,
        json={
            "rule_id": rule["id"],
            "conditions": {"source.ip": "198.51.100.0/24"},
            "reason": "Internal vulnerability scanner (approved)",
        },
    )
    assert resp.status_code == 201, resp.text
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC)
    ingest(
        client,
        key,
        [ssh_fail("198.51.100.20", "root", now - timedelta(seconds=i)) for i in range(5)],
    )
    ingest(
        client, key, [ssh_fail("203.0.113.9", "root", now - timedelta(seconds=i)) for i in range(5)]
    )
    cycle(org)
    alerts = {a.group_values["source.ip"]: a for a in alerts_by_rule(org)["Brute force"]}
    assert alerts["198.51.100.20"].status == "suppressed"
    assert alerts["203.0.113.9"].status == "new"
    with SessionLocal() as db:
        notes = db.scalars(select(Notification.title)).all()
    assert len(notes) == 1 and "203.0.113.9" in notes[0]

    # Deactivating the suppression returns the alert to "new" on the next match.
    client.delete(f"/api/v1/suppressions/{resp.json()['id']}", headers=admin_headers)
    ingest(client, key, [ssh_fail("198.51.100.20", "x", now + timedelta(seconds=1))])
    cycle(org)
    alerts = {a.group_values["source.ip"]: a for a in alerts_by_rule(org)["Brute force"]}
    assert alerts["198.51.100.20"].status == "new"


def _one_alert(client, admin_headers, org_admin):
    create_rule(client, admin_headers, BRUTE, name="Brute force")
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC)
    ingest(
        client, key, [ssh_fail("203.0.113.5", "root", now - timedelta(seconds=i)) for i in range(5)]
    )
    cycle(org_admin["org_id"])
    return client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]


def test_triage_workflow_and_rbac(client, admin_headers, org_admin, es):
    alert = _one_alert(client, admin_headers, org_admin)
    aid = alert["id"]
    analyst = create_user(client, admin_headers, "ana@lab.example.com", ["analyst"])
    create_user(client, admin_headers, "vic@lab.example.com", ["viewer"])
    viewer_h = auth_headers(client, "vic@lab.example.com", USER_PASSWORD)
    analyst_h = auth_headers(client, "ana@lab.example.com", USER_PASSWORD)

    # Viewers can read but not triage (enforced by the API, not only the UI).
    assert client.get(f"/api/v1/alerts/{aid}", headers=viewer_h).status_code == 200
    assert (
        client.post(f"/api/v1/alerts/{aid}/acknowledge", headers=viewer_h, json={}).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/alerts/{aid}/assign", headers=admin_headers, json={"assignee_id": None}
        ).status_code
        == 200
    )
    viewer_id = client.get("/api/v1/users?search=vic", headers=admin_headers).json()["items"][0][
        "id"
    ]
    bad = client.post(
        f"/api/v1/alerts/{aid}/assign", headers=admin_headers, json={"assignee_id": viewer_id}
    )
    assert bad.status_code == 400

    resp = client.post(
        f"/api/v1/alerts/{aid}/assign", headers=admin_headers, json={"assignee_id": analyst["id"]}
    )
    assert resp.json()["assignee_name"] == "ana"
    resp = client.post(
        f"/api/v1/alerts/{aid}/acknowledge", headers=analyst_h, json={"comment": "looking"}
    )
    assert resp.json()["status"] == "acknowledged"
    assert (
        client.post(f"/api/v1/alerts/{aid}/acknowledge", headers=analyst_h, json={}).status_code
        == 409
    )
    client.post(
        f"/api/v1/alerts/{aid}/comments", headers=analyst_h, json={"comment": "IP is a test VM"}
    )
    no_reason = client.post(
        f"/api/v1/alerts/{aid}/resolve", headers=analyst_h, json={"resolution": "false_positive"}
    )
    assert no_reason.status_code == 400
    done = client.post(
        f"/api/v1/alerts/{aid}/resolve",
        headers=analyst_h,
        json={"resolution": "false_positive", "comment": "lab test VM"},
    ).json()
    assert done["status"] == "resolved" and done["resolution"] == "false_positive"
    kinds = [h["kind"] for h in done["history"]]
    assert kinds == ["created", "assigned", "assigned", "status", "comment", "status"]
    reopened = client.post(
        f"/api/v1/alerts/{aid}/reopen", headers=analyst_h, json={"comment": "again"}
    )
    assert reopened.json()["status"] == "new"

    # Filters and stats
    assert (
        client.get("/api/v1/alerts?status=new&severity=high", headers=viewer_h).json()["total"] == 1
    )
    assert client.get("/api/v1/alerts?assignee=none", headers=viewer_h).json()["total"] == 0
    assert client.get("/api/v1/alerts?status=bogus", headers=viewer_h).status_code == 422
    stats = client.get("/api/v1/alerts/stats", headers=viewer_h).json()
    assert stats["open_by_severity"]["high"] == 1 and stats["by_status"]["new"] == 1

    # Audit trail
    actions = [
        e["action"]
        for e in client.get("/api/v1/audit-logs?page_size=100", headers=admin_headers).json()[
            "items"
        ]
    ]
    assert {"alert.acknowledge", "alert.resolve", "alert.reopen", "alert.assign"} <= set(actions)


def test_alerts_are_isolated_per_organization(client, admin_headers, org_admin, es):
    alert = _one_alert(client, admin_headers, org_admin)
    from app.services import bootstrap

    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other_h = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get(f"/api/v1/alerts/{alert['id']}", headers=other_h).status_code == 404
    assert client.get("/api/v1/alerts", headers=other_h).json()["total"] == 0
    assert (
        client.post(
            f"/api/v1/alerts/{alert['id']}/acknowledge", headers=other_h, json={}
        ).status_code
        == 404
    )


def test_suppress_from_alert_and_notifications(client, admin_headers, org_admin, es):
    alert = _one_alert(client, admin_headers, org_admin)
    notes = client.get("/api/v1/notifications", headers=admin_headers).json()
    assert notes["unread"] == 1 and notes["items"][0]["link"] == f"/alerts?id={alert['id']}"
    assert "[synthetic test data]" in notes["items"][0]["title"]
    client.post("/api/v1/notifications/read-all", headers=admin_headers)
    assert client.get("/api/v1/notifications", headers=admin_headers).json()["unread"] == 0

    resp = client.post(
        f"/api/v1/alerts/{alert['id']}/suppress",
        headers=admin_headers,
        json={"reason": "approved pentest", "expires_in_hours": 24},
    )
    assert resp.json()["status"] == "suppressed"
    sups = client.get("/api/v1/suppressions", headers=admin_headers).json()
    assert sups[0]["conditions"] == {"source.ip": "203.0.113.5"} and sups[0]["expires_at"]


def test_escalation_of_unacknowledged_alerts(client, admin_headers, org_admin, es):
    alert = _one_alert(client, admin_headers, org_admin)
    with SessionLocal() as db:
        db.execute(update(Alert).values(created_at=datetime.now(UTC) - timedelta(hours=2)))
        db.commit()
    cycle(org_admin["org_id"])
    detail = client.get(f"/api/v1/alerts/{alert['id']}", headers=admin_headers).json()
    assert detail["escalated_at"] and detail["history"][-1]["kind"] == "escalated"
    kinds = [
        n["kind"]
        for n in client.get("/api/v1/notifications", headers=admin_headers).json()["items"]
    ]
    assert "alert.escalated" in kinds


def test_rule_versioning_test_endpoint_and_errors(client, admin_headers, org_admin, es):
    rule = create_rule(client, admin_headers, BRUTE, name="Brute force")
    assert rule["current_version"] == 1 and rule["rule_type"] == "threshold"
    dup = client.post(
        "/api/v1/rules",
        headers=admin_headers,
        json={"name": "brute FORCE", "severity": "low", "definition": BRUTE},
    )
    assert dup.status_code == 409

    r = client.patch(
        f"/api/v1/rules/{rule['id']}",
        headers=admin_headers,
        json={"definition": {**BRUTE, "threshold": 3}, "change_note": "lower"},
    ).json()
    assert r["current_version"] == 2 and r["definition"]["threshold"] == 3
    r = client.patch(
        f"/api/v1/rules/{rule['id']}", headers=admin_headers, json={"is_enabled": False}
    ).json()
    assert r["current_version"] == 2 and not r["is_enabled"]
    r = client.post(f"/api/v1/rules/{rule['id']}/versions/1/restore", headers=admin_headers).json()
    assert r["current_version"] == 3 and r["definition"]["threshold"] == 5
    versions = client.get(f"/api/v1/rules/{rule['id']}/versions", headers=admin_headers).json()
    assert [v["version"] for v in versions] == [3, 2, 1]
    assert versions[0]["change_note"] == "Restored version 1"

    # Test endpoint: dry run over event timestamps, nothing stored.
    key = create_source(client, admin_headers)["api_key"]
    ingest(client, key, sample_events("linux_auth.log"))
    tested = client.post(
        "/api/v1/rules/test",
        headers=admin_headers,
        json={
            "definition": BRUTE,
            "start": "2026-12-12T00:00:00Z",
            "end": "2026-12-13T00:00:00Z",
        },
    )
    assert tested.status_code == 200, tested.text
    assert [m["group"] for m in tested.json()["matches"]] == [{"source.ip": "203.0.113.50"}]
    assert client.get("/api/v1/alerts", headers=admin_headers).json()["total"] == 0
    assert (
        client.post(
            "/api/v1/rules/test", headers=admin_headers, json={"definition": {"type": "match"}}
        ).status_code
        == 422
    )

    # Viewers can read rules but not change them.
    create_user(client, admin_headers, "vic@lab.example.com", ["viewer"])
    viewer_h = auth_headers(client, "vic@lab.example.com", USER_PASSWORD)
    assert client.get("/api/v1/rules", headers=viewer_h).status_code == 200
    assert (
        client.patch(
            f"/api/v1/rules/{rule['id']}", headers=viewer_h, json={"is_enabled": True}
        ).status_code
        == 403
    )


def test_broken_rule_does_not_stop_other_rules(client, admin_headers, org_admin, es):
    good = create_rule(client, admin_headers, BRUTE, name="Brute force")
    bad = create_rule(client, admin_headers, BRUTE, name="Broken")
    with SessionLocal() as db:  # simulate a corrupted stored definition
        db.execute(
            update(DetectionRule)
            .where(DetectionRule.id == bad["id"])
            .values(definition={"type": "threshold"})
        )
        db.commit()
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC)
    ingest(
        client, key, [ssh_fail("203.0.113.6", "root", now - timedelta(seconds=i)) for i in range(5)]
    )
    cycle(org_admin["org_id"])
    rules = {r["name"]: r for r in client.get("/api/v1/rules", headers=admin_headers).json()}
    assert rules["Broken"]["last_run_status"] == "error" and rules["Broken"]["last_error"]
    assert rules["Brute force"]["last_run_status"] == "success"
    assert (
        client.get(f"/api/v1/alerts?rule_id={good['id']}", headers=admin_headers).json()["total"]
        == 1
    )


def test_email_notification_via_smtp(client, admin_headers, org_admin, es, monkeypatch):
    from aiosmtpd.controller import Controller
    from aiosmtpd.handlers import Sink

    from app.core.config import get_settings

    received = []

    class Capture(Sink):
        async def handle_DATA(self, server, session, envelope):  # noqa: N802
            received.append(envelope)
            return "250 OK"

    controller = Controller(Capture(), hostname="127.0.0.1", port=8025)
    controller.start()
    try:
        settings = get_settings()
        monkeypatch.setattr(settings, "smtp_host", "127.0.0.1")
        monkeypatch.setattr(settings, "smtp_port", 8025)
        monkeypatch.setattr(settings, "smtp_starttls", False)
        _one_alert(client, admin_headers, org_admin)
    finally:
        controller.stop()
    assert len(received) == 1
    assert received[0].rcpt_tos == ["admin@lab.example.com"]
    body = received[0].content.decode()
    assert "[HIGH] Brute force: 203.0.113.5" in body and "/alerts?id=" in body
