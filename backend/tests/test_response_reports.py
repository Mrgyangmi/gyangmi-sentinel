"""Phase 08: response playbooks (approval, manual tasks, webhooks, rollback, automatic runs) and
reports (PDF/CSV, permissions, schedules) against real PostgreSQL and Elasticsearch. Events are
synthetic test data from documentation address ranges (RFC 5737)."""

import csv
import hashlib
import io
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import Alert, AuditLog, Incident, IncidentAlert, Notification, Report
from app.services import bootstrap
from app.services import reports as report_service
from app.services import response as response_service
from tests.conftest import ADMIN_PASSWORD, USER_PASSWORD, auth_headers, create_user
from tests.test_incidents_intel import brute_alert


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


@pytest.fixture
def people(client, admin_headers):
    create_user(client, admin_headers, "analyst@lab.example.com", ["analyst"])
    create_user(client, admin_headers, "approver@lab.example.com", ["admin"])
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    return {
        "admin": admin_headers,
        "analyst": auth_headers(client, "analyst@lab.example.com", USER_PASSWORD),
        "approver": auth_headers(client, "approver@lab.example.com", USER_PASSWORD),
        "viewer": auth_headers(client, "viewer@lab.example.com", USER_PASSWORD),
    }


def playbook(client, headers, steps, **extra):
    resp = client.post("/api/v1/response/playbooks", headers=headers,
                       json={"name": extra.pop("name", "Brute force response"), "steps": steps,
                             **extra})  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


def run(client, headers, pb, target_id, target_type="alert"):
    return client.post("/api/v1/response/executions", headers=headers, json={
        "playbook_id": pb["id"], "target_type": target_type, "target_id": str(target_id),
        "reason": "Lab test"})  # fmt: skip


class _Hook(BaseHTTPRequestHandler):
    status = 200
    received: list[dict] = []
    paths: list[str] = []

    def do_POST(self):  # noqa: N802
        _Hook.paths.append(self.path)
        length = int(self.headers.get("Content-Length", 0))
        _Hook.received.append(json.loads(self.rfile.read(length)))
        self.send_response(_Hook.status)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def hook_server(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "intel_feed_allow_insecure", True)
    _Hook.status, _Hook.received, _Hook.paths = 200, [], []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Hook)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


# --------------------------------------------------------------------------- playbooks


def test_step_validation_and_approval_rules(client, people):
    admin = people["admin"]
    cases = [
        ({"action": "webhook", "name": "Ticket", "params": {"url": "http://198.51.100.5/x"}},
         "must use https"),
        ({"action": "notify", "name": "N", "params": {"message": "x", "audience": "everyone"}},
         "audience"),
        ({"action": "assign", "name": "A", "params": {"to": "not-a-uuid"}}, "'to'"),
        ({"action": "manual_task", "name": "M", "params": {"instructions": "x", "kind": "wipe"}},
         "'kind'"),
        ({"action": "add_comment", "name": "C", "params": {"text": "x", "shell": "rm"}},
         "unknown parameter"),
        ({"action": "create_incident", "name": "I", "params": {"classification": "nope"}},
         "classification"),
    ]  # fmt: skip
    for step, message in cases:
        resp = client.post("/api/v1/response/playbooks", headers=admin,
                           json={"name": "Bad playbook", "steps": [step]})  # fmt: skip
        assert resp.status_code == 400, (step, resp.text)
        assert resp.json()["error"] == "invalid_step" and message in resp.json()["message"]
    resp = client.post(
        "/api/v1/response/playbooks",
        headers=admin,
        json={"name": "Bad", "steps": [{"action": "delete_host", "name": "x"}]},
    )
    assert resp.status_code == 422

    pb = playbook(client, admin, [
        {"action": "notify", "name": "Tell triage", "params": {"message": "New: {title}"}},
        {"action": "manual_task", "name": "Isolate host",
         "params": {"instructions": "Isolate in the EDR console", "kind": "isolate_host"}},
        {"action": "manual_task", "name": "Check backups",
         "params": {"instructions": "Check", "disruptive": False}},
        {"action": "add_comment", "name": "Comment", "params": {"text": "x"},
         "require_approval": True},
    ])  # fmt: skip
    assert [s["requires_approval"] for s in pb["steps"]] == [False, True, False, True]
    assert (
        client.post(
            "/api/v1/response/playbooks",
            headers=admin,
            json={"name": "brute force RESPONSE", "steps": pb["steps"][:1]},
        ).status_code
        == 409
    )


def test_playbook_permissions(client, people):
    step = [{"action": "notify", "name": "N", "params": {"message": "m"}}]
    for who in ("analyst", "viewer"):
        resp = client.post("/api/v1/response/playbooks", headers=people[who],
                           json={"name": "Mine", "steps": step})  # fmt: skip
        assert resp.status_code == 403
    pb = playbook(client, people["admin"], step)
    assert client.get("/api/v1/response/playbooks", headers=people["viewer"]).status_code == 200
    assert client.get("/api/v1/response/actions", headers=people["viewer"]).status_code == 200
    resp = client.patch(f"/api/v1/response/playbooks/{pb['id']}", headers=people["admin"],
                        json={"description": "v2"})  # fmt: skip
    assert resp.json()["version"] == 2


def test_manual_run_with_internal_actions_and_rollback(client, people, org_admin, es):
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.61")
    pb = playbook(client, people["admin"], [
        {"action": "notify", "name": "Tell triage", "params": {"message": "[{severity}] {title}"}},
        {"action": "assign", "name": "Take it", "params": {"to": "requester"}},
        {"action": "add_comment", "name": "Note", "params": {"text": "Playbook started"}},
        {"action": "create_incident", "name": "Open incident",
         "params": {"classification": "brute_force", "title": "Brute force from {title}"}},
    ])  # fmt: skip
    assert run(client, people["viewer"], pb, alert.id).status_code == 403
    resp = run(client, people["analyst"], pb, alert.id)
    assert resp.status_code == 201, resp.text
    e = resp.json()
    assert e["status"] == "completed" and e["requested_by_name"] == "analyst"
    assert [s["status"] for s in e["steps"]] == ["succeeded"] * 4
    assert e["steps"][0]["output"]["recipients"] >= 2
    assert e["steps"][1]["reversible"] is True
    incident_id = e["steps"][3]["output"]["incident_id"]
    with SessionLocal() as db:
        a = db.get(Alert, alert.id)
        assert a.assignee_id is not None
        assert db.get(IncidentAlert, (incident_id, alert.id)) is not None
        assert db.get(Incident, incident_id).classification == "brute_force"
        assert db.scalar(select(Notification).where(Notification.kind == "response.notify"))

    # A second run reuses the open incident instead of creating another one.
    e2 = run(client, people["analyst"], pb, alert.id).json()
    assert e2["steps"][3]["output"]["reused"] is True

    resp = client.post(f"/api/v1/response/executions/{e['id']}/rollback",
                       headers=people["analyst"], json={"reason": "Wrong analyst"})  # fmt: skip
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "rolled_back"
    assert resp.json()["steps"][1]["status"] == "rolled_back"
    with SessionLocal() as db:
        # Rollback restores the assignee as it was before this run (the second run's own
        # assignment is still recorded in history).
        assert db.get(Alert, alert.id).assignee_id is None
    assert client.post(f"/api/v1/response/executions/{e['id']}/rollback",
                       headers=people["analyst"],
                       json={"reason": "again"}).status_code == 409  # fmt: skip
    # Incident-creating playbooks only run on alerts.
    assert run(client, people["analyst"], pb, incident_id, "incident").status_code == 400


def test_approval_manual_task_and_separation_of_duties(client, people, org_admin, es):
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.62")
    pb = playbook(client, people["admin"], [
        {"action": "manual_task", "name": "Isolate lab-web-01",
         "params": {"instructions": "Isolate {target} in the EDR console", "kind": "isolate_host"}},
        {"action": "add_comment", "name": "Record", "params": {"text": "Host isolated"}},
    ])  # fmt: skip
    e = run(client, people["admin"], pb, alert.id).json()
    assert e["status"] == "awaiting_approval" and e["waiting_step"] == "Isolate lab-web-01"
    assert e["can_approve"] is False  # the requester cannot approve
    with SessionLocal() as db:
        notes = db.scalars(select(Notification).where(Notification.kind == "response.approval"))
        assert [n.title for n in notes] == ["Approval needed: Isolate lab-web-01"]
    url = f"/api/v1/response/executions/{e['id']}"
    resp = client.post(f"{url}/approve", headers=people["admin"], json={"reason": "Approved"})
    assert resp.status_code == 403 and "own request" in resp.json()["message"]
    assert client.post(f"{url}/approve", headers=people["analyst"],
                       json={"reason": "ok"}).status_code == 403  # fmt: skip
    assert client.get(url, headers=people["approver"]).json()["can_approve"] is True
    resp = client.post(f"{url}/approve", headers=people["approver"],
                       json={"reason": "Confirmed brute force in lab"})  # fmt: skip
    e = resp.json()
    assert e["status"] == "waiting_manual"
    step = e["steps"][0]
    assert step["status"] == "manual_pending" and step["decided_by_name"] == "approver"
    assert "Isolate " + alert.title in step["output"]["instructions"]
    assert client.post(f"{url}/steps/2/complete", headers=people["analyst"],
                       json={"note": "done"}).status_code == 409  # fmt: skip
    resp = client.post(f"{url}/steps/1/complete", headers=people["analyst"],
                       json={"note": "Isolated via EDR console, ticket LAB-1"})  # fmt: skip
    e = resp.json()
    assert e["status"] == "completed"
    assert e["steps"][0]["completed_by_name"] == "analyst"
    assert e["steps"][0]["output"]["completion_note"].startswith("Isolated")
    with SessionLocal() as db:
        actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]
        assert "response.approve" in actions and "response.manual_done" in actions

    # Rejection stops the run; later steps are skipped.
    e = run(client, people["admin"], pb, alert.id).json()
    resp = client.post(f"/api/v1/response/executions/{e['id']}/reject",
                       headers=people["approver"], json={"reason": "Not needed"})  # fmt: skip
    assert resp.json()["status"] == "rejected"
    assert [s["status"] for s in resp.json()["steps"]] == ["rejected", "skipped"]

    # Cancel a waiting run.
    e = run(client, people["admin"], pb, alert.id).json()
    resp = client.post(f"/api/v1/response/executions/{e['id']}/cancel",
                       headers=people["analyst"], json={"reason": "Duplicate"})  # fmt: skip
    assert resp.json()["status"] == "cancelled"
    stats = client.get("/api/v1/response/stats", headers=people["viewer"]).json()
    assert stats == {"awaiting_approval": 0, "waiting_manual": 0}


def test_webhook_needs_approval_and_failures_are_handled(client, people, org_admin, es,
                                                         hook_server):  # fmt: skip
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.63")
    pb = playbook(client, people["admin"], [
        {"action": "webhook", "name": "Create ticket",
         "params": {"url": f"{hook_server}/ticket?token=secret", "include_details": True}},
        {"action": "add_comment", "name": "Note", "params": {"text": "Ticket created"}},
    ])  # fmt: skip
    assert pb["steps"][0]["params"]["url"].endswith("/ticket?…")  # token not shown
    e = run(client, people["analyst"], pb, alert.id).json()
    assert e["status"] == "awaiting_approval" and _Hook.received == []
    e = client.post(f"/api/v1/response/executions/{e['id']}/approve", headers=people["approver"],
                    json={"reason": "Ticket allowed"}).json()  # fmt: skip
    assert e["status"] == "completed", e
    assert e["steps"][0]["output"] == {"status_code": 200, "host": "127.0.0.1"}
    [body] = _Hook.received
    assert body["target"]["id"] == str(alert.id) and body["details"]["synthetic"] is True

    # A failing webhook fails the run and skips the remaining steps.
    _Hook.status = 500
    e = run(client, people["analyst"], pb, alert.id).json()
    e = client.post(f"/api/v1/response/executions/{e['id']}/approve", headers=people["approver"],
                    json={"reason": "Allowed"}).json()  # fmt: skip
    assert e["status"] == "failed"
    assert [s["status"] for s in e["steps"]] == ["failed", "skipped"]
    assert "answered 500" in e["steps"][0]["error"]

    # continue_on_error lets later steps run.
    resp = client.patch(f"/api/v1/response/playbooks/{pb['id']}", headers=people["admin"], json={
        "steps": [
            {"action": "webhook", "name": "Create ticket", "params": {"url": f"{hook_server}/t"},
             "continue_on_error": True},
            {"action": "add_comment", "name": "Note", "params": {"text": "Ticket attempted"}},
        ]})  # fmt: skip
    assert resp.status_code == 200, resp.text
    e = run(client, people["analyst"], pb, alert.id).json()
    e = client.post(f"/api/v1/response/executions/{e['id']}/approve", headers=people["approver"],
                    json={"reason": "Allowed"}).json()  # fmt: skip
    assert e["status"] == "completed"
    assert [s["status"] for s in e["steps"]] == ["failed", "succeeded"]
    assert e["playbook_version"] == 2

    # Saving the playbook as the editor shows it (masked URL) keeps the stored token.
    _Hook.status = 200
    pb2 = playbook(client, people["admin"], [
        {"action": "webhook", "name": "Hook", "params": {"url": f"{hook_server}/x?token=keep"}},
    ], name="Masked round trip")  # fmt: skip
    shown = pb2["steps"]
    assert shown[0]["params"]["url"].endswith("/x?…")
    resp = client.patch(f"/api/v1/response/playbooks/{pb2['id']}", headers=people["admin"],
                        json={"steps": shown})  # fmt: skip
    assert resp.status_code == 200, resp.text
    e = run(client, people["analyst"], pb2, alert.id).json()
    before = len(_Hook.paths)
    client.post(f"/api/v1/response/executions/{e['id']}/approve", headers=people["approver"],
                json={"reason": "Allowed"})  # fmt: skip
    assert _Hook.paths[before:] == ["/x?token=keep"]


def test_automatic_trigger_runs_once_per_alert(client, people, org_admin, es):
    pb = playbook(client, people["admin"], [
        {"action": "notify", "name": "Tell triage", "params": {"message": "Auto: {title}"}},
        {"action": "assign", "name": "Assign", "params": {"to": "requester"},
         "continue_on_error": True},
    ], trigger="alert", trigger_min_severity="high")  # fmt: skip
    playbook(client, people["admin"], [
        {"action": "notify", "name": "Critical only", "params": {"message": "x"}}],
        name="Critical alerts", trigger="alert", trigger_min_severity="critical")  # fmt: skip
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.64")
    assert alert.severity == "high"
    with SessionLocal() as db:
        assert response_service.run_automatic(db) == 1
        assert response_service.run_automatic(db) == 0
    items = client.get(f"/api/v1/response/executions?target_id={alert.id}",
                       headers=people["viewer"]).json()["items"]  # fmt: skip
    [e] = items
    assert e["mode"] == "automatic" and e["playbook_id"] == pb["id"]
    detail = client.get(f"/api/v1/response/executions/{e['id']}", headers=people["viewer"]).json()
    # "requester" has no meaning in an automatic run: the step fails and the run continues.
    assert [s["status"] for s in detail["steps"]] == ["succeeded", "failed"]
    assert "automatic" in detail["steps"][1]["error"]
    overview = client.get("/api/v1/dashboard/overview", headers=people["admin"]).json()
    assert overview["response"] == {"awaiting_approval": 0, "waiting_manual": 0}


def test_response_tenant_isolation(client, people, org_admin, es):
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.65")
    pb = playbook(
        client,
        people["admin"],
        [{"action": "add_comment", "name": "Note", "params": {"text": "x"}}],
    )
    e = run(client, people["admin"], pb, alert.id).json()
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get("/api/v1/response/playbooks", headers=other).json() == []
    assert client.get(f"/api/v1/response/executions/{e['id']}", headers=other).status_code == 404
    assert run(client, other, pb, alert.id).status_code == 404
    own = playbook(client, other, [{"action": "add_comment", "name": "N", "params": {"text": "x"}}])
    assert run(client, other, own, alert.id).status_code == 404
    resp = client.post("/api/v1/response/playbooks", headers=other, json={
        "name": "Assign to stranger",
        "steps": [{"action": "assign", "name": "A", "params": {"to": str(org_admin["admin_id"])}}],
    })  # fmt: skip
    assert resp.status_code == 400


# --------------------------------------------------------------------------- reports


def test_report_catalogue_and_permissions(client, people):
    viewer = {t["type"]: t["allowed"] for t in
              client.get("/api/v1/reports/types", headers=people["viewer"]).json()}  # fmt: skip
    assert viewer["alerts"] is True and viewer["audit"] is False
    assert client.post("/api/v1/reports", headers=people["viewer"],
                       json={"report_type": "alerts"}).status_code == 403  # fmt: skip
    resp = client.post("/api/v1/reports", headers=people["analyst"],
                       json={"report_type": "audit"})  # fmt: skip
    assert resp.status_code == 403 and "audit:read" in resp.json()["message"]
    assert client.post("/api/v1/reports", headers=people["admin"],
                       json={"report_type": "nope"}).status_code == 400  # fmt: skip


@pytest.mark.parametrize("fmt", ["pdf", "csv"])
def test_every_report_type_generates(client, people, org_admin, es, fmt):
    brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.66")
    for report_type in report_service.REPORT_TYPES:
        resp = client.post("/api/v1/reports", headers=people["admin"],
                           json={"report_type": report_type, "format": fmt})  # fmt: skip
        assert resp.status_code == 201, resp.text
        report = resp.json()
        if report_type == "mitre":  # ATT&CK is not loaded in this test: stored as failed.
            assert report["status"] == "failed" and "not loaded" in report["error"]
            continue
        assert report["status"] == "completed", (report_type, report["error"])
        dl = client.get(f"/api/v1/reports/{report['id']}/download", headers=people["admin"])
        assert dl.status_code == 200
        assert hashlib.sha256(dl.content).hexdigest() == report["sha256"]
        assert dl.headers["x-report-sha256"] == report["sha256"]
        assert f".{fmt}" in dl.headers["content-disposition"]
        if fmt == "pdf":
            assert dl.content.startswith(b"%PDF")
        else:
            text = dl.content.decode("utf-8-sig")
            assert text.startswith("# Organization,Lab") and "\n## " in text
    reports = client.get("/api/v1/reports", headers=people["viewer"]).json()
    types = {r["report_type"] for r in reports["items"]}
    assert "audit" not in types and "alerts" in types  # viewer sees only what they may read


def test_report_contents(client, people, org_admin, es):
    alert = brute_alert(client, people["admin"], org_admin["org_id"], ip="198.51.100.67")
    for report_type in ("alerts", "compliance", "user_activity"):
        report = client.post(
            "/api/v1/reports",
            headers=people["admin"],
            json={"report_type": report_type, "format": "csv"},
        ).json()
        text = client.get(f"/api/v1/reports/{report['id']}/download",
                          headers=people["admin"]).content.decode("utf-8-sig")  # fmt: skip
        rows = list(csv.reader(io.StringIO(text)))
        if report_type == "alerts":
            assert any(r[:1] and r[3:4] == [alert.title] and r[-1] == "yes" for r in rows)
            assert any("not proof" in ",".join(r) for r in rows)
        elif report_type == "compliance":
            assert any("NOT a certification" in ",".join(r) for r in rows)
            assert ["Authentication", "Active accounts with MFA enabled", "0 of 4", "A.8.5"] in rows
        else:
            assert any(r[:2] == ["admin@lab.example.com", "user.create"] for r in rows)
    with SessionLocal() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "report.download"))


def test_report_period_validation(client, people):
    now = datetime.now(UTC)
    for body in (
        {"period_start": now.isoformat(), "period_end": (now - timedelta(days=1)).isoformat()},
        {"period_start": (now - timedelta(days=400)).isoformat(), "period_end": now.isoformat()},
        {"period_start": "2026-12-01T00:00:00", "period_end": "2026-12-02T00:00:00"},
    ):
        resp = client.post("/api/v1/reports", headers=people["admin"],
                           json={"report_type": "alerts", **body})  # fmt: skip
        assert resp.status_code == 400, body


def test_csv_neutralizes_formulas():
    data = report_service.ReportData(
        "T",
        datetime.now(UTC),
        datetime.now(UTC),
        [report_service.Section("S", ["a"], [['=HYPERLINK("x")'], ["+1"], ["normal"]])],
    )
    text = report_service.render_csv(data, []).decode("utf-8-sig")
    assert "'=HYPERLINK" in text and "'+1" in text and "\nnormal" in text.replace("\r", "")


def test_schedules(client, people, org_admin):
    assert report_service.next_run("daily", datetime(2026, 12, 12, 15, tzinfo=UTC)) == datetime(
        2026, 12, 13, tzinfo=UTC
    )
    assert report_service.next_run("weekly", datetime(2026, 12, 12, tzinfo=UTC)) == datetime(
        2026, 12, 14, tzinfo=UTC
    )  # a Monday
    assert report_service.next_run("monthly", datetime(2026, 12, 12, tzinfo=UTC)) == datetime(
        2027, 1, 1, tzinfo=UTC
    )
    assert report_service.previous_period("monthly", datetime(2027, 1, 1, tzinfo=UTC)) == (
        datetime(2026, 12, 1, tzinfo=UTC),
        datetime(2027, 1, 1, tzinfo=UTC),
    )

    resp = client.post(
        "/api/v1/reports/schedules",
        headers=people["analyst"],
        json={"name": "Weekly audit", "report_type": "audit", "frequency": "weekly"},
    )
    assert resp.status_code == 403
    resp = client.post(
        "/api/v1/reports/schedules",
        headers=people["admin"],
        json={
            "name": "Daily summary",
            "report_type": "security_summary",
            "frequency": "daily",
            "format": "csv",
        },
    )
    assert resp.status_code == 201, resp.text
    sched = resp.json()
    with SessionLocal() as db:
        assert report_service.run_due_schedules(db) == 0
        later = datetime.fromisoformat(sched["next_run_at"]) + timedelta(minutes=1)
        assert report_service.run_due_schedules(db, now=later) == 1
        report = db.scalar(select(Report).where(Report.schedule_id == sched["id"]))
        assert report.status == "completed" and report.requested_by is None
        assert report.period_end == datetime.fromisoformat(sched["next_run_at"])
        assert report.period_end - report.period_start == timedelta(days=1)
    updated = client.get("/api/v1/reports/schedules", headers=people["admin"]).json()[0]
    assert updated["last_run_at"] and updated["next_run_at"] > sched["next_run_at"]
    assert client.delete(f"/api/v1/reports/schedules/{sched['id']}",
                         headers=people["admin"]).status_code == 204  # fmt: skip


def test_report_tenant_isolation(client, people):
    report = client.post("/api/v1/reports", headers=people["admin"],
                         json={"report_type": "endpoints"}).json()  # fmt: skip
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get(f"/api/v1/reports/{report['id']}/download", headers=other).status_code == 404
    assert client.get("/api/v1/reports", headers=other).json()["total"] == 0
