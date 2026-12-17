"""Phase 06: incident management and threat intelligence against real PostgreSQL and
Elasticsearch. All events are synthetic test data using documentation address ranges
(RFC 5737) and reserved example domains."""

import base64
import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from pydantic import SecretStr
from sqlalchemy import select, update

from app.db.session import SessionLocal
from app.models import Alert, AlertHistory, AuditLog, IncidentEvidence, ThreatFeed, ThreatIndicator
from app.services import bootstrap
from app.services import intel as intel_service
from app.services.detection.runner import run_cycle
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    auth_headers,
    create_source,
    create_user,
    ingest,
)


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def ssh_fail(ip: str, at: datetime, user: str = "root") -> dict:
    return {
        "message": f"Dec 12 10:00:00 lab-web-01 sshd[1]: Failed password for {user} from {ip} "
        "port 40000 ssh2",
        "timestamp": iso(at),
        "labels": {"synthetic": "true"},
    }


def zeek_dns(query: str, at: datetime) -> dict:
    line = {"_path": "dns", "ts": iso(at), "uid": "CTest1", "id.orig_h": "192.0.2.11",
            "id.orig_p": 40001, "id.resp_h": "198.51.100.53", "id.resp_p": 53, "proto": "udp",
            "trans_id": 7, "query": query, "qtype_name": "A", "rcode_name": "NOERROR"}  # fmt: skip
    return {"message": json.dumps(line), "labels": {"synthetic": "true"}}


def cycle(org_id) -> None:
    with SessionLocal() as db:
        run_cycle(db, organization_id=org_id)


def created_comment(alert_id) -> str:
    with SessionLocal() as db:
        return db.scalar(
            select(AlertHistory.comment).where(
                AlertHistory.alert_id == alert_id, AlertHistory.kind == "created"
            )
        )


def org_alerts(org_id) -> list[Alert]:
    with SessionLocal() as db:
        return list(db.scalars(select(Alert).where(Alert.organization_id == org_id)).all())


def brute_alert(client, headers, org_id, ip="198.51.100.21") -> Alert:
    """A real alert from a threshold rule over ingested synthetic SSH failures."""
    resp = client.post("/api/v1/rules", headers=headers, json={
        "name": f"Brute force {ip}", "severity": "high",
        "definition": {"type": "threshold", "group_by": ["source.ip"], "threshold": 3,
                       "window_minutes": 10,
                       "selection": {"all": [{"field": "event.outcome", "value": "failure"},
                                             {"field": "source.ip", "value": ip}]}},
    })  # fmt: skip
    assert resp.status_code == 201, resp.text
    key = create_source(client, headers, name=f"auth {ip}")["api_key"]
    now = datetime.now(UTC)
    assert (
        ingest(
            client, key, [ssh_fail(ip, now - timedelta(seconds=i)) for i in range(4)]
        ).status_code
        == 202
    )
    cycle(org_id)
    [alert] = [a for a in org_alerts(org_id) if a.group_values.get("source.ip") == ip]
    return alert


def indicator_rule(client, headers, **definition):
    resp = client.post("/api/v1/rules", headers=headers, json={
        "name": "Indicator observed", "severity": "high",
        "definition": {"type": "indicator_match", **definition},
    })  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


# --------------------------------------------------------------------------- parsing (unit)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("198.51.100.7", ("ipv4", "198.51.100.7")),
        ("2001:DB8:0:0::1", ("ipv6", "2001:db8::1")),
        ("Evil.Example.COM.", ("domain", "evil.example.com")),
        ("evil[.]example[.]net", ("domain", "evil.example.net")),
        ("hxxps://BAD.example.org/path?q=1", ("url", "https://bad.example.org/path?q=1")),
        ("D41D8CD98F00B204E9800998ECF8427E", ("md5", "d41d8cd98f00b204e9800998ecf8427e")),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")),  # noqa: E501
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
        ("not an indicator", None),
        ("localhost", None),
        ("abc123", None),
        ("ftp://example.com/x", None),
    ],
)  # fmt: skip
def test_classify_and_refang(raw, expected):
    assert intel_service.classify(raw) == expected


def test_parse_text_and_csv_lists():
    text = "# comment\n198.51.100.7  scanner\n\nevil[.]example.com\n198.51.100.7\nnonsense!\n"
    r = intel_service.parse_indicators(text)
    assert [(i.type, i.value) for i in r.items] == [
        ("ipv4", "198.51.100.7"), ("domain", "evil.example.com")]  # fmt: skip
    assert r.skipped == 1 and "line 6" in r.errors[0]
    forced = intel_service.parse_indicators("198.51.100.7\nevil.example.com\n", "text", "domain")
    assert [i.value for i in forced.items] == ["evil.example.com"] and forced.skipped == 1

    csv_text = (
        "Indicator,type,confidence,category\n203.0.113.5,ipv4,90,c2\nbad.example.net,,x,zzz\n"
    )
    r = intel_service.parse_indicators(csv_text, "csv")
    assert [(i.value, i.confidence, i.category) for i in r.items] == [
        ("203.0.113.5", 90, "c2"), ("bad.example.net", None, None)]  # fmt: skip
    assert intel_service.parse_indicators("a,b\n1,2\n", "csv").errors == [
        "CSV needs a 'value' or 'indicator' column"]  # fmt: skip


def test_feed_url_checks_block_ssrf(monkeypatch):
    from app.core.config import get_settings

    check = intel_service.check_feed_url
    for url, message in [
        ("http://feeds.example.com/list.txt", "https"),
        ("https://user:pw@feeds.example.com/x", "credentials"),
        ("https://127.0.0.1/list.txt", "private or local"),
        ("https://[::1]/list.txt", "private or local"),
        ("https://169.254.169.254/latest/meta-data", "private or local"),
        ("https://10.1.2.3/x", "private or local"),
        ("file:///etc/passwd", "https"),
    ]:
        with pytest.raises(intel_service.FeedError, match=message):
            check(url)
    monkeypatch.setattr(get_settings(), "intel_feed_allow_insecure", True)
    check("http://127.0.0.1:9/list.txt")  # lab setting: allowed


def test_insecure_feed_setting_refused_in_production(monkeypatch):
    from app.core.config import get_settings

    settings = get_settings().model_copy(
        update={"environment": "production", "debug": False, "secret_key": SecretStr("s" * 64),
                "intel_feed_allow_insecure": True}
    )  # fmt: skip
    with pytest.raises(RuntimeError, match="INTEL_FEED_ALLOW_INSECURE"):
        settings.assert_production_safe()


def test_production_refuses_development_defaults():
    from app.core.config import get_settings

    good = {
        "environment": "production", "debug": False, "secret_key": SecretStr("s" * 64),
        "intel_feed_allow_insecure": False,
        "database_url": "postgresql+psycopg://sentinel:Str0ng-db-pass@db:5432/sentinel",
        "elasticsearch_password": SecretStr("Str0ng-es-pass"), "redis_url": "redis://redis:6379/0",
        "cors_origins": ["https://siem.example.org"],
    }  # fmt: skip
    get_settings().model_copy(update=good).assert_production_safe()  # no error
    for change, message in [
        (
            {"database_url": "postgresql+psycopg://sentinel:sentinel_dev@db/sentinel"},
            "DATABASE_URL",
        ),
        ({"elasticsearch_password": None}, "ELASTICSEARCH_PASSWORD"),
        ({"elasticsearch_password": SecretStr("es_dev_password")}, "ELASTICSEARCH_PASSWORD"),
        ({"redis_url": None}, "REDIS_URL"),
        ({"cors_origins": ["*"]}, "CORS_ORIGINS"),
    ]:
        with pytest.raises(RuntimeError, match=message):
            get_settings().model_copy(update={**good, **change}).assert_production_safe()


# --------------------------------------------------------------------------- indicators API


def test_indicator_crud_review_and_permissions(client, admin_headers, org_admin):
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    create_user(client, admin_headers, "analyst@lab.example.com", ["analyst"])
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    analyst = auth_headers(client, "analyst@lab.example.com", USER_PASSWORD)

    body = {"type": "ipv4", "value": " 198.51.100.66 ", "confidence": 80, "category": "scanner",
            "tags": ["Scan", "scan", " lab "]}  # fmt: skip
    assert client.post("/api/v1/intel/indicators", headers=viewer, json=body).status_code == 403
    resp = client.post("/api/v1/intel/indicators", headers=analyst, json=body)
    assert resp.status_code == 201, resp.text
    ind = resp.json()
    assert ind["value"] == "198.51.100.66" and ind["status"] == "unverified"
    assert ind["tags"] == ["scan", "lab"] and ind["source_key"] == "manual"
    assert ind["expires_at"] is not None  # manual indicators expire by default (90 days)
    assert client.post("/api/v1/intel/indicators", headers=analyst, json=body).status_code == 409
    bad = client.post("/api/v1/intel/indicators", headers=analyst,
                      json={"type": "ipv4", "value": "evil.example.com"})  # fmt: skip
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_indicator"

    # Viewers can read and look up.
    listing = client.get("/api/v1/intel/indicators?q=198.51.100", headers=viewer).json()
    assert listing["total"] == 1
    look = client.get("/api/v1/intel/lookup?value=198.51.100[.]66", headers=viewer).json()
    assert look["recognized_type"] == "ipv4" and len(look["indicators"]) == 1

    url = f"/api/v1/intel/indicators/{ind['id']}"
    resp = client.post(f"{url}/review", headers=analyst, json={"status": "false_positive"})
    assert resp.status_code == 400 and resp.json()["error"] == "note_required"
    resp = client.post(
        f"{url}/review",
        headers=analyst,
        json={"status": "false_positive", "note": "Our own vulnerability scanner"},
    )
    assert resp.status_code == 200 and resp.json()["reviewed_by"] is not None
    active = client.get("/api/v1/intel/indicators?state=active", headers=viewer).json()
    assert active["total"] == 0  # false positives are not active

    resp = client.patch(url, headers=analyst, json={"confidence": 10, "expires_in_days": 1})
    assert resp.status_code == 200 and resp.json()["confidence"] == 10
    assert client.delete(url, headers=viewer).status_code == 403
    assert client.delete(url, headers=analyst).status_code == 204

    with SessionLocal() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert {"intel.indicator.create", "intel.indicator.review", "intel.indicator.update",
            "intel.indicator.delete"} <= actions  # fmt: skip


def test_import_is_idempotent_and_never_overrides_review(client, admin_headers, org_admin):
    text = "198.51.100.70\n198.51.100.71\nevil.example.com\nnot valid\n"
    body = {"text": text, "source_name": "Lab list", "confidence": 60}
    resp = client.post("/api/v1/intel/indicators/import", headers=admin_headers, json=body)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"added": 3, "refreshed": 0, "skipped": 1,
                           "errors": ["line 4: 'not' is not a valid indicator"]}  # fmt: skip
    items = client.get("/api/v1/intel/indicators", headers=admin_headers).json()["items"]
    assert {i["status"] for i in items} == {"unverified"}  # imports are never auto-confirmed
    target = next(i for i in items if i["value"] == "198.51.100.70")
    client.post(f"/api/v1/intel/indicators/{target['id']}/review", headers=admin_headers,
                json={"status": "false_positive", "note": "lab gateway"})  # fmt: skip

    again = client.post("/api/v1/intel/indicators/import", headers=admin_headers, json=body)
    assert again.json()["added"] == 0 and again.json()["refreshed"] == 3
    after = client.get(f"/api/v1/intel/indicators/{target['id']}", headers=admin_headers).json()
    assert after["status"] == "false_positive"

    stats = client.get("/api/v1/intel/stats", headers=admin_headers).json()
    assert stats["total"] == 3 and stats["active"] == 2
    assert stats["by_status"] == {"unverified": 2, "confirmed": 0, "false_positive": 1}


def test_indicators_are_isolated_per_organization(client, admin_headers, org_admin):
    resp = client.post("/api/v1/intel/indicators", headers=admin_headers,
                       json={"type": "domain", "value": "evil.example.com"})  # fmt: skip
    ind_id = resp.json()["id"]
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other_h = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get(f"/api/v1/intel/indicators/{ind_id}", headers=other_h).status_code == 404
    assert client.get("/api/v1/intel/indicators", headers=other_h).json()["total"] == 0
    assert client.get("/api/v1/intel/lookup?value=evil.example.com",
                      headers=other_h).json()["indicators"] == []  # fmt: skip


# --------------------------------------------------------------------------- feeds


class _FeedHandler(BaseHTTPRequestHandler):
    body = b""
    status = 200

    def do_GET(self):  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/list.txt")
            self.end_headers()
            return
        self.send_response(self.status)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


@pytest.fixture
def feed_server(monkeypatch):
    """A local HTTP server serving a test feed. The lab setting allows http and loopback."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "intel_feed_allow_insecure", True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FeedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def test_feed_lifecycle(client, admin_headers, org_admin, feed_server, monkeypatch):
    _FeedHandler.body = b"# test feed (synthetic)\n203.0.113.200\n203.0.113.201\nbad.example.net\n"
    _FeedHandler.status = 200
    resp = client.post("/api/v1/intel/feeds", headers=admin_headers, json={
        "name": "Lab feed", "url": f"{feed_server}/list.txt", "default_confidence": 40,
        "default_category": "scanner", "ttl_days": 7})  # fmt: skip
    assert resp.status_code == 201, resp.text
    feed = resp.json()
    assert (
        client.post(
            "/api/v1/intel/feeds",
            headers=admin_headers,
            json={"name": "Lab feed", "url": f"{feed_server}/x"},
        ).status_code
        == 409
    )

    resp = client.post(f"/api/v1/intel/feeds/{feed['id']}/refresh", headers=admin_headers)
    assert resp.json() == {"ok": True, "added": 3, "refreshed": 0, "skipped": 0, "error": None}
    items = client.get(f"/api/v1/intel/indicators?feed_id={feed['id']}",
                       headers=admin_headers).json()["items"]  # fmt: skip
    assert len(items) == 3
    assert {(i["status"], i["confidence"], i["category"]) for i in items} == {
        ("unverified", 40, "scanner")}  # fmt: skip
    assert all(i["expires_at"] for i in items)
    # Feed indicators cannot be deleted one by one.
    resp = client.delete(f"/api/v1/intel/indicators/{items[0]['id']}", headers=admin_headers)
    assert resp.status_code == 400 and resp.json()["error"] == "feed_indicator"

    # Errors are recorded on the feed and do not raise.
    _FeedHandler.status = 500
    resp = client.post(f"/api/v1/intel/feeds/{feed['id']}/refresh", headers=admin_headers)
    assert resp.json()["ok"] is False and "500" in resp.json()["error"]
    feeds = client.get("/api/v1/intel/feeds", headers=admin_headers).json()
    assert feeds[0]["last_error"] and feeds[0]["indicator_count"] == 3
    _FeedHandler.status = 200

    # Redirects are refused (the final URL must be configured explicitly).
    client.patch(f"/api/v1/intel/feeds/{feed['id']}", headers=admin_headers,
                 json={"url": f"{feed_server}/redirect"})  # fmt: skip
    resp = client.post(f"/api/v1/intel/feeds/{feed['id']}/refresh", headers=admin_headers)
    assert "redirects" in resp.json()["error"]

    # Oversized feeds are refused.
    monkeypatch.setattr(intel_service.get_settings(), "intel_feed_max_bytes", 10)
    client.patch(f"/api/v1/intel/feeds/{feed['id']}", headers=admin_headers,
                 json={"url": f"{feed_server}/list.txt"})  # fmt: skip
    resp = client.post(f"/api/v1/intel/feeds/{feed['id']}/refresh", headers=admin_headers)
    assert "larger than" in resp.json()["error"]

    # Deleting the feed removes its indicators.
    assert (
        client.delete(f"/api/v1/intel/feeds/{feed['id']}", headers=admin_headers).status_code == 204
    )  # noqa: E501
    assert client.get("/api/v1/intel/indicators", headers=admin_headers).json()["total"] == 0


def test_worker_refreshes_due_feeds_only(client, admin_headers, org_admin, feed_server):
    _FeedHandler.body = b"203.0.113.210\n"
    _FeedHandler.status = 200
    client.post("/api/v1/intel/feeds", headers=admin_headers,
                json={"name": "Due", "url": f"{feed_server}/a", "interval_hours": 1})  # fmt: skip
    client.post("/api/v1/intel/feeds", headers=admin_headers,
                json={"name": "Off", "url": f"{feed_server}/b", "is_enabled": False})  # fmt: skip
    with SessionLocal() as db:
        assert intel_service.refresh_due_feeds(db) == 1
        assert intel_service.refresh_due_feeds(db) == 0  # not due again for an hour
        later = datetime.now(UTC) + timedelta(hours=1, minutes=1)
        assert intel_service.refresh_due_feeds(db, later) == 1
        feed = db.scalar(select(ThreatFeed).where(ThreatFeed.name == "Due"))
        assert feed.last_success_at is not None and feed.last_count == 1


def test_feed_url_validation_on_create(client, admin_headers, org_admin):
    resp = client.post("/api/v1/intel/feeds", headers=admin_headers,
                       json={"name": "Plain", "url": "http://feeds.example.com/x"})  # fmt: skip
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_feed_url"


# --------------------------------------------------------------------------- indicator matching


def test_indicator_match_rule_creates_alerts(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    indicator_rule(client, admin_headers, min_confidence=50)
    for body in (
        {"type": "ipv4", "value": "198.51.100.99", "confidence": 90, "category": "c2",
         "status": "confirmed"},
        {"type": "domain", "value": "bad.example.net", "confidence": 70},
        {"type": "ipv4", "value": "198.51.100.98", "confidence": 20},  # below min_confidence
        {"type": "ipv4", "value": "198.51.100.97", "confidence": 90},  # marked false positive
    ):  # fmt: skip
        assert client.post("/api/v1/intel/indicators", headers=admin_headers,
                           json=body).status_code == 201  # fmt: skip
    fp = client.get("/api/v1/intel/lookup?value=198.51.100.97", headers=admin_headers).json()
    client.post(
        f"/api/v1/intel/indicators/{fp['indicators'][0]['id']}/review",
        headers=admin_headers,
        json={"status": "false_positive", "note": "lab host"},
    )

    now = datetime.now(UTC)
    auth = create_source(client, admin_headers)["api_key"]
    events = [ssh_fail("198.51.100.99", now - timedelta(seconds=i)) for i in range(3)]
    events += [ssh_fail("198.51.100.98", now), ssh_fail("198.51.100.97", now)]
    assert ingest(client, auth, events).status_code == 202
    zeek = create_source(client, admin_headers, name="lab zeek", source_type="zeek")["api_key"]
    assert ingest(client, zeek, [zeek_dns("BAD.example.net", now)]).status_code == 202
    cycle(org)

    alerts = {a.group_values["sentinel.indicator"]: a for a in org_alerts(org)}
    assert set(alerts) == {"198.51.100.99", "bad.example.net"}
    ip_alert = alerts["198.51.100.99"]
    assert ip_alert.event_count == 3 and ip_alert.synthetic
    assert "confidence 90, confirmed" in created_comment(ip_alert.id)
    assert "source.ip" in created_comment(ip_alert.id)
    dns_comment = created_comment(alerts["bad.example.net"].id)
    assert "unverified" in dns_comment and "dns.question.name" in dns_comment

    with SessionLocal() as db:
        hits = dict(db.execute(select(ThreatIndicator.value, ThreatIndicator.hit_count)).all())
    assert hits["198.51.100.99"] == 3 and hits["bad.example.net"] == 1
    assert hits["198.51.100.98"] == 0 and hits["198.51.100.97"] == 0
    hit_list = client.get("/api/v1/intel/indicators?state=hit", headers=admin_headers).json()
    assert hit_list["total"] == 2


def test_indicator_rule_confirmed_only_and_expiry(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    indicator_rule(client, admin_headers, include_unverified=False, min_confidence=0)
    client.post("/api/v1/intel/indicators", headers=admin_headers,
                json={"type": "ipv4", "value": "198.51.100.80"})  # unverified  # fmt: skip
    resp = client.post(
        "/api/v1/intel/indicators",
        headers=admin_headers,
        json={"type": "ipv4", "value": "198.51.100.81", "status": "confirmed"},
    )
    expired_id = client.post("/api/v1/intel/indicators", headers=admin_headers, json={
        "type": "ipv4", "value": "198.51.100.82", "status": "confirmed"}).json()["id"]  # fmt: skip
    assert resp.status_code == 201
    with SessionLocal() as db:
        db.execute(update(ThreatIndicator).where(ThreatIndicator.id == expired_id)
                   .values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))  # fmt: skip
        db.commit()
    now = datetime.now(UTC)
    key = create_source(client, admin_headers)["api_key"]
    ingest(client, key, [ssh_fail(f"198.51.100.{n}", now) for n in (80, 81, 82)])
    cycle(org)
    assert [a.group_values["sentinel.indicator"] for a in org_alerts(org)] == ["198.51.100.81"]
    expired = client.get("/api/v1/intel/indicators?state=expired", headers=admin_headers).json()
    assert expired["total"] == 1


def test_indicator_rule_test_endpoint(client, admin_headers, org_admin, es):
    client.post("/api/v1/intel/indicators", headers=admin_headers,
                json={"type": "ipv4", "value": "198.51.100.90", "confidence": 90})  # fmt: skip
    key = create_source(client, admin_headers)["api_key"]
    ingest(client, key, [ssh_fail("198.51.100.90", datetime.now(UTC))])
    resp = client.post("/api/v1/rules/test", headers=admin_headers, json={
        "definition": {"type": "indicator_match"},
        "start": iso(datetime.now(UTC) - timedelta(hours=1))})  # fmt: skip
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert len(result["matches"]) == 1
    assert result["matches"][0]["group"] == {"sentinel.indicator": "198.51.100.90"}


# --------------------------------------------------------------------------- incidents


def test_incident_lifecycle(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    alert = brute_alert(client, admin_headers, org)
    create_user(client, admin_headers, "analyst@lab.example.com", ["analyst"])
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    analyst = auth_headers(client, "analyst@lab.example.com", USER_PASSWORD)
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    pickers = client.get("/api/v1/incidents/assignees", headers=viewer).json()
    analyst_id = next(u["id"] for u in pickers if u["full_name"] == "analyst")
    viewer_id = client.get("/api/v1/users", headers=admin_headers).json()["items"]
    viewer_id = next(u["id"] for u in viewer_id if u["email"] == "viewer@lab.example.com")

    body = {"title": "SSH brute force against lab-web-01", "classification": "brute_force",
            "alert_ids": [str(alert.id)]}  # fmt: skip
    assert client.post("/api/v1/incidents", headers=viewer, json=body).status_code == 403
    resp = client.post("/api/v1/incidents", headers=analyst, json=body)
    assert resp.status_code == 201, resp.text
    inc = resp.json()
    assert inc["ref"] == "INC-0001" and inc["status"] == "open"
    assert inc["severity"] == "high"  # from the linked alert
    assert inc["alert_count"] == 1 and inc["alerts"][0]["id"] == str(alert.id)
    assert inc["allowed_transitions"] == ["investigating", "contained", "resolved"]
    second = client.post(
        "/api/v1/incidents", headers=analyst, json={"title": "Second incident", "severity": "low"}
    ).json()
    assert second["ref"] == "INC-0002"

    url = f"/api/v1/incidents/{inc['id']}"
    # Assignee must be able to manage incidents.
    resp = client.patch(url, headers=analyst, json={"assignee_id": viewer_id})
    assert resp.status_code == 400
    resp = client.patch(
        url, headers=analyst, json={"assignee_id": analyst_id, "severity": "critical"}
    )
    assert resp.status_code == 200 and resp.json()["assignee_name"] == "analyst"

    # Alert detail shows the incident.
    detail = client.get(f"/api/v1/alerts/{alert.id}", headers=viewer).json()
    assert detail["incidents"] == [{"id": inc["id"], "ref": "INC-0001",
                                    "title": body["title"], "status": "open"}]  # fmt: skip

    # Status workflow.
    resp = client.post(f"{url}/status", headers=analyst, json={"status": "closed"})
    assert resp.status_code == 409
    resp = client.post(f"{url}/status", headers=analyst, json={"status": "contained"})
    assert resp.status_code == 200 and resp.json()["contained_at"]
    resp = client.post(f"{url}/status", headers=analyst,
                       json={"status": "resolved", "summary": "short"})  # fmt: skip
    assert resp.status_code == 400 and resp.json()["error"] == "summary_required"
    summary = "Source address blocked at the firewall; root SSH login disabled; no success seen."
    resp = client.post(f"{url}/status", headers=analyst,
                       json={"status": "resolved", "summary": summary})  # fmt: skip
    assert resp.status_code == 200 and resp.json()["resolution_summary"] == summary
    resp = client.post(f"{url}/status", headers=analyst, json={"status": "investigating"})
    assert resp.status_code == 200 and resp.json()["resolved_at"] is None  # reopened
    client.post(f"{url}/status", headers=analyst, json={"status": "resolved", "summary": summary})
    resp = client.post(f"{url}/status", headers=analyst, json={"status": "closed"})
    assert resp.status_code == 200 and resp.json()["closed_at"]

    # Notes, unlinking, listing and filters.
    assert client.post(f"{url}/notes", headers=viewer, json={"body": "x"}).status_code == 403
    note = client.post(f"{url}/notes", headers=analyst, json={"body": "Checked auth logs."})
    assert note.status_code == 201 and note.json()["author_name"] == "analyst"
    resp = client.request("DELETE", f"{url}/alerts/{alert.id}", headers=analyst,
                          json={"reason": "linked by mistake"})  # fmt: skip
    assert resp.status_code == 204
    assert client.get(url, headers=viewer).json()["alerts"] == []
    assert client.post(f"{url}/alerts", headers=analyst,
                       json={"alert_ids": [str(alert.id)]}).json() == {"added": 1}  # fmt: skip

    listing = client.get("/api/v1/incidents?status=closed", headers=viewer).json()
    assert [i["ref"] for i in listing["items"]] == ["INC-0001"]
    assert (
        client.get("/api/v1/incidents?q=INC-2", headers=viewer).json()["items"][0]["ref"]
        == "INC-0002"
    )  # noqa: E501
    assert client.get("/api/v1/incidents?q=brute", headers=viewer).json()["total"] == 1
    assert client.get("/api/v1/incidents?assignee=none", headers=viewer).json()["total"] == 1

    timeline = client.get(f"{url}/timeline", headers=viewer).json()
    kinds = [t["kind"] for t in timeline]
    assert "activity_first_seen" in kinds and kinds.count("status") == 5
    assert timeline == sorted(timeline, key=lambda t: t["at"])

    stats = client.get("/api/v1/incidents/stats", headers=viewer).json()
    assert stats["open"] == 1 and stats["by_status"]["closed"] == 1
    assert stats["mean_seconds_to_resolve"] is not None
    overview = client.get("/api/v1/dashboard/overview", headers=viewer).json()
    assert overview["incidents"]["open"] == 1 and overview["intel"]["active"] == 0

    with SessionLocal() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert {"incident.create", "incident.update", "incident.status", "incident.note",
            "incident.unlink_alert", "incident.link_alerts"} <= actions  # fmt: skip


def test_incident_evidence_hashing_and_custody(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    alert = brute_alert(client, admin_headers, org)
    inc = client.post(
        "/api/v1/incidents",
        headers=admin_headers,
        json={"title": "Evidence test", "alert_ids": [str(alert.id)]},
    ).json()
    url = f"/api/v1/incidents/{inc['id']}"
    content = b"synthetic test capture\n" * 100
    digest = hashlib.sha256(content).hexdigest()
    b64 = base64.b64encode(content).decode()

    resp = client.post(f"{url}/evidence/file", headers=admin_headers, json={
        "name": "capture.txt", "content_base64": b64, "sha256": "0" * 64})  # fmt: skip
    assert resp.status_code == 400 and resp.json()["error"] == "hash_mismatch"
    resp = client.post(f"{url}/evidence/file", headers=admin_headers,
                       json={"name": "../etc/passwd", "content_base64": b64})  # fmt: skip
    assert resp.status_code == 422
    resp = client.post(f"{url}/evidence/file", headers=admin_headers,
                       json={"name": "x.bin", "content_base64": "not base64!!"})  # fmt: skip
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_base64"
    resp = client.post(f"{url}/evidence/file", headers=admin_headers, json={
        "name": "capture.txt", "content_base64": b64, "sha256": digest.upper(),
        "content_type": "text/plain", "description": "auth log excerpt"})  # fmt: skip
    assert resp.status_code == 201, resp.text
    file_ev = resp.json()
    assert file_ev["sha256"] == digest and file_ev["size"] == len(content)
    assert [c["action"] for c in file_ev["custody"]] == ["collected"]

    event_id = alert.evidence_event_ids[0]
    resp = client.post(f"{url}/evidence/event", headers=admin_headers,
                       json={"event_id": event_id, "description": "first failure"})  # fmt: skip
    assert resp.status_code == 201, resp.text
    assert resp.json()["source_ref"] == event_id
    resp = client.post(f"{url}/evidence/event", headers=admin_headers,
                       json={"event_id": "does-not-exist"})  # fmt: skip
    assert resp.status_code == 404
    resp = client.post(f"{url}/evidence/alert", headers=admin_headers,
                       json={"alert_id": str(alert.id)})  # fmt: skip
    assert resp.status_code == 201

    ev_url = f"{url}/evidence/{file_ev['id']}"
    dl = client.get(f"{ev_url}/download", headers=admin_headers)
    assert dl.status_code == 200 and dl.content == content
    assert dl.headers["content-type"] == "application/octet-stream"
    assert dl.headers["x-evidence-sha256"] == digest
    assert dl.headers["x-evidence-hash-matches"] == "true"
    assert 'filename="capture.txt"' in dl.headers["content-disposition"]
    assert client.post(f"{ev_url}/verify", headers=admin_headers).json()["hash_matches"] is True

    # Tampering with stored content is detected.
    with SessionLocal() as db:
        db.execute(update(IncidentEvidence).where(IncidentEvidence.id == file_ev["id"])
                   .values(content=b"tampered"))  # fmt: skip
        db.commit()
    result = client.post(f"{ev_url}/verify", headers=admin_headers).json()
    assert result["hash_matches"] is False and result["stored_sha256"] == digest

    detail = client.get(url, headers=admin_headers).json()
    assert len(detail["evidence"]) == 3
    custody = next(e for e in detail["evidence"] if e["id"] == file_ev["id"])["custody"]
    assert [(c["action"], c["hash_matches"]) for c in custody] == [
        ("collected", True),
        ("downloaded", True),
        ("verified", True),
        ("verified", False),
    ]

    report = client.get(f"{url}/report.md", headers=admin_headers)
    assert report.status_code == 200 and report.headers["content-type"].startswith("text/markdown")
    text = report.text
    assert text.startswith("# INC-0001: Evidence test") and digest in text
    assert "(synthetic test data)" in text and "not by itself proof" in text
    assert "HASH MISMATCH" in text


def test_evidence_size_limit(client, admin_headers, org_admin, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "evidence_max_bytes", 1024)
    inc = client.post("/api/v1/incidents", headers=admin_headers, json={"title": "Size"}).json()
    b64 = base64.b64encode(b"x" * 1025).decode()
    resp = client.post(f"/api/v1/incidents/{inc['id']}/evidence/file", headers=admin_headers,
                       json={"name": "big.bin", "content_base64": b64})  # fmt: skip
    assert resp.status_code == 400 and resp.json()["error"] == "evidence_too_large"


def test_incidents_are_isolated_per_organization(client, admin_headers, org_admin, es):
    org = org_admin["org_id"]
    alert = brute_alert(client, admin_headers, org)
    inc = client.post(
        "/api/v1/incidents",
        headers=admin_headers,
        json={"title": "Lab only", "alert_ids": [str(alert.id)]},
    ).json()
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", ADMIN_PASSWORD)
        db.commit()
    other_h = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    assert client.get(f"/api/v1/incidents/{inc['id']}", headers=other_h).status_code == 404
    assert client.get("/api/v1/incidents", headers=other_h).json()["total"] == 0
    # Another organization cannot link our alert into its incident.
    resp = client.post("/api/v1/incidents", headers=other_h,
                       json={"title": "Steal", "alert_ids": [str(alert.id)]})  # fmt: skip
    assert resp.status_code == 404
    own = client.post("/api/v1/incidents", headers=other_h, json={"title": "Other one"}).json()
    assert own["ref"] == "INC-0001"  # numbering is per organization
    for path in ("timeline", "report.md"):
        assert client.get(f"/api/v1/incidents/{inc['id']}/{path}",
                          headers=other_h).status_code == 404  # fmt: skip
