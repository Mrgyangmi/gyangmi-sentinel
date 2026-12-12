"""Phase 05: network sensor normalizers, agent enrollment and intake, offline detection, network
analytics. Real PostgreSQL and Elasticsearch; all events are synthetic test data."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from app.db.session import SessionLocal
from app.models import Alert, AuditLog, DetectionRule, Endpoint, EnrollmentToken
from app.schemas.events import RawEvent
from app.services import bootstrap
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.rules import seed_default_rules
from app.services.detection.runner import ensure_defaults_seeded, run_cycle
from app.services.endpoints import mark_offline
from app.services.ingest.normalizers import NORMALIZERS, NormalizationError
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    auth_headers,
    create_source,
    create_user,
    ingest,
    sample_events,
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


def norm(source_type: str, event: dict):
    return NORMALIZERS[source_type](RawEvent.model_validate(event), NOW)


def lines(name: str) -> list[dict]:
    return sample_events(name)


def cycle(org_id) -> None:
    with SessionLocal() as db:
        run_cycle(db, organization_id=org_id)


def alert_titles(org_id) -> list[str]:
    with SessionLocal() as db:
        return sorted(db.scalars(select(Alert.title).where(Alert.organization_id == org_id)).all())


# --------------------------------------------------------------------------- normalizers


def test_zeek_normalizer_maps_each_log_kind():
    events = [norm("zeek", e) for e in lines("zeek.log")]
    by_action = {}
    for e in events:
        by_action.setdefault(e.action, []).append(e)
    conn = by_action["zeek-conn"][0]
    assert conn.source_ip == "192.0.2.10" and conn.destination_port == 443
    assert conn.transport == "tcp" and conn.ecs["network"]["protocol"] == "ssl"
    assert conn.ecs["network"]["bytes"] == 1840 + 52310
    assert conn.ecs["event"]["duration"] == 2_410_000_000
    assert by_action["zeek-conn"][2].outcome == "failure"  # S0: no answer
    nx = [e for e in by_action["zeek-dns"] if e.ecs["dns"]["response_code"] == "NXDOMAIN"]
    assert len(nx) == 2 and nx[0].outcome == "failure"
    http = by_action["zeek-http"][1]
    assert http.ecs["http"]["response"]["status_code"] == 404 and http.outcome == "failure"
    assert by_action["zeek-ssl"][0].ecs["tls"]["client"]["server_name"] == "portal.example.com"
    notice = by_action["zeek-notice"][0]
    assert notice.kind == "alert" and "intrusion_detection" in notice.category
    assert notice.ecs["rule"]["name"] == "Scan::Port_Scan" and notice.source_ip == "203.0.113.99"


def test_zeek_epoch_timestamps_and_kind_inference():
    rec = {"ts": 1797076800.5, "uid": "C1", "id.orig_h": "192.0.2.1", "id.orig_p": 1,
           "id.resp_h": "192.0.2.2", "id.resp_p": 53, "proto": "udp", "query": "example.com",
           "qtype_name": "A", "rcode_name": "NOERROR"}  # fmt: skip
    n = norm("zeek", {"message": json.dumps(rec)})
    assert n.action == "zeek-dns" and n.timestamp.year == 2026


def test_suricata_normalizer():
    events = {e.action + str(e.severity or ""): e for e in
              (norm("suricata", x) for x in lines("suricata_eve.log"))}  # fmt: skip
    high = events["suricata-alert1"]
    assert high.kind == "alert" and high.ecs["rule"]["id"] == "9000001"
    assert high.source_ip == "203.0.113.81" and high.transport == "tcp"
    assert high.type == ["allowed"]
    assert events["suricata-alert2"].ecs["rule"]["category"] == "Attempted Information Leak"
    flow = events["suricata-flow"]
    assert flow.ecs["network"]["bytes"] == 2020 and flow.ecs["destination"]["bytes"] == 1400
    assert events["suricata-tls"].ecs["tls"]["client"]["server_name"] == "portal.example.com"


@pytest.mark.parametrize(
    ("source_type", "event", "reason"),
    [
        ("zeek", {"message": "not json"}, "invalid_json"),
        ("zeek", {"message": "[1,2]"}, "invalid_json"),
        ("suricata", {"message": json.dumps({"timestamp": "2026-12-12T10:00:00Z"})}, "not_eve"),
        ("suricata", {"message": json.dumps({"event_type": "dns"})}, "missing_timestamp"),
        ("agent", {"message": "x", "fields": {"kind": "shell"}}, "unknown_agent_event"),
        ("agent", {"message": "x", "fields": {"kind": "log", "log_type": "windows_security"}},
         "unknown_log_type"),
        ("agent", {"timestamp": "2026-12-12T10:00:00Z", "fields": {"kind": "fim", "path": "/x",
                                                                    "change": "burned"}},
         "invalid_fim_event"),
    ],
)  # fmt: skip
def test_rejections_have_reasons(source_type, event, reason):
    with pytest.raises(NormalizationError) as exc:
        norm(source_type, event)
    assert exc.value.reason == reason


def test_agent_normalizer_delegates_and_maps_fim_and_process():
    line = (
        "Dec 12 10:00:00 other-name sshd[9]: Failed password for root from 203.0.113.5 port 1 ssh2"
    )
    n = norm("agent", {"message": line, "host": {"name": "lab-web-01"},
                       "fields": {"kind": "log", "log_type": "linux_auth",
                                  "path": "/var/log/auth.log"}})  # fmt: skip
    assert n.dataset == "linux_auth" and n.outcome == "failure" and n.host_name == "lab-web-01"
    assert n.extra["log_host"] == "other-name"
    assert n.ecs["log"]["file"]["path"] == "/var/log/auth.log"

    fim = norm("agent", {"timestamp": "2026-12-12T10:00:00Z", "host": {"name": "lab-web-01"},
                         "fields": {"kind": "fim", "path": "/etc/sudoers", "change": "modified",
                                    "sha256": "a" * 64, "previous_sha256": "b" * 64,
                                    "size": 812, "mode": "0440"}})  # fmt: skip
    assert fim.dataset == "agent.fim" and fim.action == "file-modified"
    assert fim.ecs["file"]["name"] == "sudoers" and fim.ecs["file"]["directory"] == "/etc"

    proc = norm("agent", {"timestamp": "2026-12-12T10:00:00Z",
                          "fields": {"kind": "process", "pid": 4242, "ppid": 1, "name": "nc",
                                     "executable": "/usr/bin/nc", "user": "www-data",
                                     "command_line": "nc -l 4444"}})  # fmt: skip
    assert proc.dataset == "agent.process" and proc.process_pid == 4242
    assert proc.user_name == "www-data" and proc.ecs["process"]["parent"]["pid"] == 1


# --------------------------------------------------------------------------- enrollment


def make_token(client, headers, **body):
    resp = client.post("/api/v1/endpoints/enrollment-tokens", headers=headers,
                       json={"name": "lab", **body})  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


def enroll(client, token, hostname="lab-web-01"):
    return client.post("/api/v1/agents/enroll", json={
        "token": token, "hostname": hostname,
        "inventory": {"os_family": "linux", "os_name": "Ubuntu", "os_version": "24.04",
                      "kernel_version": "6.8.0", "architecture": "x86_64",
                      "agent_version": "0.5.0", "ip_addresses": ["192.0.2.30", "bad-ip"]},
    })  # fmt: skip


def enrolled(client, headers, hostname="lab-web-01"):
    token = make_token(client, headers)["token"]
    resp = enroll(client, token, hostname)
    assert resp.status_code == 201, resp.text
    return resp.json()


def agent_headers(key):
    return {"X-Sentinel-Agent-Key": key}


def test_enrollment_tokens_are_single_use_hashed_and_expire(client, admin_headers, org_admin, es):
    token = make_token(client, admin_headers)
    assert token["token"].startswith("gse_") and token["state"] == "active"
    with SessionLocal() as db:
        stored = db.scalar(select(EnrollmentToken))
        assert stored.token_hash != token["token"] and token["token"] not in str(stored.__dict__)

    first = enroll(client, token["token"])
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["agent_key"].startswith("gsa_")
    assert (
        body["policy"]["heartbeat_seconds"] == 30 and "/etc/sudoers" in body["policy"]["fim_paths"]
    )
    assert enroll(client, token["token"], "second").status_code == 401  # used up

    listed = client.get("/api/v1/endpoints/enrollment-tokens", headers=admin_headers).json()
    assert listed[0]["state"] == "used" and "token" not in listed[0]

    multi = make_token(client, admin_headers, max_uses=2)
    assert client.delete(f"/api/v1/endpoints/enrollment-tokens/{multi['id']}",
                         headers=admin_headers).json()["state"] == "revoked"  # fmt: skip
    assert enroll(client, multi["token"]).status_code == 401

    expiring = make_token(client, admin_headers)
    with SessionLocal() as db:
        db.execute(update(EnrollmentToken).where(EnrollmentToken.id == expiring["id"])
                   .values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))  # fmt: skip
        db.commit()
    assert enroll(client, expiring["token"]).status_code == 401
    assert enroll(client, "gse_made-up-token-value").status_code == 401

    endpoints = client.get("/api/v1/endpoints", headers=admin_headers).json()
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep["hostname"] == "lab-web-01" and ep["state"] == "online"
    assert ep["ip_addresses"] == ["192.0.2.30"] and ep["os_name"] == "Ubuntu"
    with SessionLocal() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert {"agent_token.create", "agent_token.revoke", "endpoint.enroll"} <= actions


def test_endpoint_permissions(client, admin_headers, org_admin, es):
    enrolled(client, admin_headers)
    create_user(client, admin_headers, "analyst@lab.example.com", roles=["analyst"])
    create_user(client, admin_headers, "viewer@lab.example.com", roles=["viewer"])
    analyst = auth_headers(client, "analyst@lab.example.com", USER_PASSWORD)
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    for h in (analyst, viewer):
        assert client.get("/api/v1/endpoints", headers=h).status_code == 200
        assert client.get("/api/v1/endpoints/policy", headers=h).status_code == 200
        assert client.post("/api/v1/endpoints/enrollment-tokens", headers=h,
                           json={"name": "x"}).status_code == 403  # fmt: skip
        assert client.put("/api/v1/endpoints/policy", headers=h,
                          json={"heartbeat_seconds": 60}).status_code == 403  # fmt: skip
    assert client.get("/api/v1/endpoints").status_code == 401


def test_heartbeat_updates_inventory_and_returns_policy(client, admin_headers, org_admin, es):
    agent = enrolled(client, admin_headers)
    resp = client.post("/api/v1/agents/heartbeat", headers=agent_headers(agent["agent_key"]), json={
        "inventory": {"agent_version": "0.5.1", "ip_addresses": ["192.0.2.31"]},
        "metrics": {"cpu_percent": 12.5, "memory_total_bytes": 8_000_000_000,
                    "memory_used_bytes": 2_000_000_000, "uptime_seconds": 3600},
        "dropped_events": 3,
    })  # fmt: skip
    assert resp.status_code == 200, resp.text
    assert resp.json()["policy"]["version"] == 1
    ep = client.get(f"/api/v1/endpoints/{agent['endpoint_id']}", headers=admin_headers).json()
    assert ep["agent_version"] == "0.5.1" and ep["ip_addresses"] == ["192.0.2.31"]
    assert ep["metrics"]["cpu_percent"] == 12.5 and ep["dropped_events"] == 3

    upd = client.put("/api/v1/endpoints/policy", headers=admin_headers, json={
        "heartbeat_seconds": 60, "fim_paths": ["/etc/passwd", "/etc/passwd", "/opt/app/config"],
        "log_files": [{"path": "/var/log/suricata/eve.json", "log_type": "suricata"}],
    })  # fmt: skip
    assert upd.status_code == 200, upd.text
    assert upd.json()["version"] == 2 and upd.json()["fim_paths"] == [
        "/etc/passwd",
        "/opt/app/config",
    ]
    again = client.post("/api/v1/agents/heartbeat", headers=agent_headers(agent["agent_key"]),
                        json={})  # fmt: skip
    assert again.json()["policy"]["heartbeat_seconds"] == 60
    assert again.json()["policy"]["log_files"][0]["log_type"] == "suricata"

    for bad in (
        {"fim_paths": ["etc/passwd"]},
        {"fim_paths": ["/etc/../root"]},
        {"log_files": [{"path": "/x", "log_type": "evtx"}]},
        {"heartbeat_seconds": 1},
    ):
        assert client.put("/api/v1/endpoints/policy", headers=admin_headers,
                          json=bad).status_code == 422, bad  # fmt: skip

    assert client.post("/api/v1/agents/heartbeat", headers=agent_headers("gsa_wrong"),
                       json={}).status_code == 401  # fmt: skip
    assert client.post("/api/v1/agents/heartbeat", json={}).status_code == 401


def syslog_time(t: datetime) -> str:
    """The time as a syslog line writes it (no year, no zone; parsed as UTC)."""
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S}"


def test_agent_events_are_stored_with_enrolled_identity(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    agent = enrolled(client, admin_headers)
    ts = datetime.now(UTC)
    events = [
        {"message": f"{syslog_time(ts - timedelta(seconds=30 - i))} spoofed sshd[1]: Failed "
                    f"password for root from 198.51.100.70 port 4000{i} ssh2",
         "timestamp": (ts - timedelta(seconds=30 - i)).isoformat(),
         "host": {"name": "someone-else"},
         "fields": {"kind": "log", "log_type": "linux_auth", "path": "/var/log/auth.log"},
         "labels": {"synthetic": "true"}}
        for i in range(6)
    ] + [
        {"timestamp": ts.isoformat(), "labels": {"synthetic": "true"},
         "fields": {"kind": "fim", "path": "/etc/sudoers", "change": "modified",
                    "sha256": "c" * 64, "previous_sha256": "d" * 64}},
        {"timestamp": ts.isoformat(), "labels": {"synthetic": "true"},
         "fields": {"kind": "process", "pid": 77, "name": "bash", "user": "root"}},
        {"timestamp": ts.isoformat(), "fields": {"kind": "status", "action": "endpoint-offline"}},
    ]  # fmt: skip
    resp = client.post("/api/v1/agents/events", headers=agent_headers(agent["agent_key"]),
                       json={"events": events})  # fmt: skip
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["accepted"] == 8 and body["failed"] == 1
    assert body["failures"][0]["reason"] == "unknown_agent_event"  # agents cannot fake status

    since = (ts - timedelta(hours=1)).isoformat()
    found = client.get("/api/v1/events", headers=admin_headers,
                       params={"dataset": "linux_auth", "start": since}
                       ).json()["items"]  # fmt: skip
    assert len(found) == 6
    assert all(e["host"]["name"] == "lab-web-01" for e in found)
    assert found[0]["agent"]["id"] == agent["endpoint_id"]

    with SessionLocal() as db:
        seed_default_rules(db, org)
    cycle(org)
    titles = alert_titles(org)
    assert "Critical system file changed: lab-web-01, /etc/sudoers" in titles
    assert any(t.startswith("Repeated authentication failures from one source") for t in titles)


def test_offline_detection_alert_and_recovery(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    agent = enrolled(client, admin_headers, "lab-db-01")
    with SessionLocal() as db:
        seed_default_rules(db, org)
        db.execute(update(Endpoint).values(last_seen_at=datetime.now(UTC) - timedelta(minutes=10)))
        db.commit()
        assert mark_offline(db) == 1
        assert mark_offline(db) == 0  # only on the transition
    ep = client.get(f"/api/v1/endpoints/{agent['endpoint_id']}", headers=admin_headers).json()
    assert ep["state"] == "offline" and ep["went_offline_at"] is not None
    cycle(org)
    assert "Endpoint agent stopped reporting: lab-db-01" in alert_titles(org)

    client.post("/api/v1/agents/heartbeat", headers=agent_headers(agent["agent_key"]), json={})
    ep = client.get(f"/api/v1/endpoints/{agent['endpoint_id']}", headers=admin_headers).json()
    assert ep["state"] == "online"
    status_events = client.get("/api/v1/events", headers=admin_headers, params={
        "dataset": "agent.status", "start": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    }).json()["items"]  # fmt: skip
    actions = sorted(e["event"]["action"] for e in status_events)
    assert actions == ["endpoint-enrolled", "endpoint-offline", "endpoint-online"]
    summary = client.get("/api/v1/endpoints/summary", headers=admin_headers).json()
    assert summary == {"total": 1, "online": 1, "offline": 0, "revoked": 0}


def test_revoke_stops_the_agent_key(client, admin_headers, org_admin, es):
    agent = enrolled(client, admin_headers)
    key = agent_headers(agent["agent_key"])
    assert client.post(f"/api/v1/endpoints/{agent['endpoint_id']}/revoke", headers=admin_headers,
                       json={"reason": "x"}).status_code == 422  # reason too short  # fmt: skip
    resp = client.post(f"/api/v1/endpoints/{agent['endpoint_id']}/revoke", headers=admin_headers,
                       json={"reason": "laptop retired"})  # fmt: skip
    assert resp.json()["state"] == "revoked"
    assert client.post("/api/v1/agents/heartbeat", headers=key, json={}).status_code == 401
    assert (
        client.post("/api/v1/agents/events", headers=key, json={"events": [{}]}).status_code == 401
    )
    upd = client.patch(
        f"/api/v1/endpoints/{agent['endpoint_id']}",
        headers=admin_headers,
        json={"display_name": "Old laptop", "tags": ["Lab", "lab", " retired "]},
    )
    assert upd.json()["tags"] == ["lab", "retired"]


def test_endpoint_tenant_isolation(client, admin_headers, org_admin, es):
    agent = enrolled(client, admin_headers)
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other_h = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get("/api/v1/endpoints", headers=other_h).json() == []
    assert (
        client.get(f"/api/v1/endpoints/{agent['endpoint_id']}", headers=other_h).status_code == 404
    )
    assert client.post(f"/api/v1/endpoints/{agent['endpoint_id']}/revoke", headers=other_h,
                       json={"reason": "not mine"}).status_code == 404  # fmt: skip


# --------------------------------------------------------------------------- network


def ship_network(client, headers):
    zeek = create_source(client, headers, name="lab zeek", source_type="zeek")
    suri = create_source(client, headers, name="lab suricata", source_type="suricata")
    r1 = ingest(client, zeek["api_key"], lines("zeek.log")).json()
    r2 = ingest(client, suri["api_key"], lines("suricata_eve.log")).json()
    assert (r1["accepted"], r1["failed"], r2["accepted"], r2["failed"]) == (12, 0, 8, 0)


def test_network_overview(client, admin_headers, org_admin, es):
    ship_network(client, admin_headers)
    resp = client.get("/api/v1/network/overview", headers=admin_headers, params={"range": "30d"})
    assert resp.status_code == 200, resp.text
    net = resp.json()
    assert net["events"] == 20 and net["ids_alerts"] == 4  # 3 Suricata alerts + 1 Zeek notice
    assert net["bytes"] == (1840 + 52310) + (42 + 120) + (620 + 1400) + (620 + 1400)
    assert net["by_dataset"] == {"zeek": 12, "suricata": 8}
    assert net["protocols"]["dns"] >= 4 and net["protocols"]["http"] >= 3
    assert net["top_talkers_bytes"]["192.0.2.10"] == 1840 + 52310 + 620 + 1400 + 620 + 1400
    assert net["top_domains"]["qx7vb2k9.example.invalid"] == 3
    assert net["dns_failed"] == 3
    assert net["ids_by_severity"] == {"1": 1, "2": 1, "3": 1}
    assert "Scan::Port_Scan" in net["ids_signatures"]
    assert net["tls_server_names"]["portal.example.com"] == 2

    create_user(client, admin_headers, "nobody@lab.example.com", roles=["viewer"])
    with SessionLocal() as db:
        from sqlalchemy import text

        db.execute(text("DELETE FROM user_roles WHERE user_id = (SELECT id FROM users "
                        "WHERE email = 'nobody@lab.example.com')"))  # fmt: skip
        db.commit()
    nobody = auth_headers(client, "nobody@lab.example.com", USER_PASSWORD)
    assert client.get("/api/v1/network/overview", headers=nobody).status_code == 403


def test_network_rules_raise_alerts(client, admin_headers, org_admin, es, monkeypatch):
    org = org_admin["org_id"]
    # The samples are dated 12 December 2026; scan from the first sample onwards.
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_initial_lookback_hours", 24 * 400)
    with SessionLocal() as db:
        seed_default_rules(db, org)
        db.execute(update(DetectionRule).values(last_checkpoint=None))
        db.commit()
    ship_network(client, admin_headers)
    cycle(org)
    titles = alert_titles(org)
    assert any(t.startswith("Network IDS alert (Suricata, high severity)") for t in titles)
    assert any(t.startswith("Network IDS alert (Suricata, medium severity)") for t in titles)
    assert any(t.startswith("Zeek notice") for t in titles)
    assert not any("DNS query to .invalid" in t for t in titles)  # severity 3: no built-in rule


def test_new_builtin_rules_are_offered_to_existing_organizations(org_admin):
    org = org_admin["org_id"]
    phase03 = [r for r in DEFAULT_RULES if not r["builtin_key"].startswith(
        ("endpoint-", "fim-", "ids-", "dns-"))]  # fmt: skip
    with SessionLocal() as db:
        from app.services.detection import rules as rule_service

        monkey_rules = list(rule_service.DEFAULT_RULES)
        rule_service.DEFAULT_RULES[:] = phase03
        try:
            seed_default_rules(db, org)
        finally:
            rule_service.DEFAULT_RULES[:] = monkey_rules
        # Simulate a v0.3.0 marker that did not list keys.
        db.execute(update(AuditLog).where(AuditLog.action == "rule.seed_defaults")
                   .values(details={"added": len(phase03)}))  # fmt: skip
        db.commit()
        assert ensure_defaults_seeded(db) == len(DEFAULT_RULES) - len(phase03)
        assert ensure_defaults_seeded(db) == 0
        total = db.scalars(select(DetectionRule).where(DetectionRule.organization_id == org)).all()
        assert len(total) == len(DEFAULT_RULES)


def test_dashboard_includes_endpoint_and_network_sections(client, admin_headers, org_admin, es):
    enrolled(client, admin_headers)
    zeek = create_source(client, admin_headers, name="lab zeek", source_type="zeek")
    now = datetime.now(UTC).timestamp()
    rec = {"ts": now - 60, "uid": "C9", "id.orig_h": "192.0.2.50", "id.orig_p": 1,
           "id.resp_h": "198.51.100.9", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF",
           "orig_bytes": 100, "resp_bytes": 900}  # fmt: skip
    assert ingest(client, zeek["api_key"], [{"message": json.dumps(rec)}]).status_code == 202
    body = client.get("/api/v1/dashboard/overview", headers=admin_headers).json()
    assert body["endpoints"] == {"total": 1, "online": 1, "offline": 0, "revoked": 0}
    assert body["network"]["events"] == 1 and body["network"]["bytes"] == 1000


def test_oversized_request_bodies_are_refused_before_parsing(client):
    big = b'{"events": [' + b'"x",' * 2_000_000 + b'"x"]}'
    resp = client.post("/api/v1/agents/events", content=big,
                       headers={"Content-Type": "application/json"})  # fmt: skip
    assert resp.status_code == 413
    assert resp.json()["error"] == "payload_too_large"


def test_agent_sources_cannot_be_created_or_given_a_source_key(client, admin_headers):
    resp = client.post("/api/v1/logs/sources", headers=admin_headers,
                       json={"name": "fake agent", "source_type": "agent"})  # fmt: skip
    assert resp.status_code == 400
    assert resp.json()["error"] == "agent_source_managed"

    agent = enrolled(client, admin_headers)
    sources = client.get("/api/v1/logs/sources", headers=admin_headers).json()
    source = next(s for s in sources if s["source_type"] == "agent")
    assert agent["endpoint_id"]
    resp = client.post(f"/api/v1/logs/sources/{source['id']}/rotate-key", headers=admin_headers)
    assert resp.status_code == 400
