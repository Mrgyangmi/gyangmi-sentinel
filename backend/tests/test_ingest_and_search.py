"""Ingestion, search, integrity and retention against real PostgreSQL + Elasticsearch."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update

from app.db.session import SessionLocal
from app.models import SecurityEventBatch
from tests.conftest import (
    USER_PASSWORD,
    auth_headers,
    create_source,
    create_user,
    ingest,
    sample_events,
)

ACCEPTED = "Dec 12 10:00:01 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2"


def test_source_key_is_shown_once_and_required(client, admin_headers, es):
    source = create_source(client, admin_headers)
    assert source["api_key"].startswith("gsk_")
    assert source["api_key"].startswith(source["api_key_prefix"])
    listed = client.get("/api/v1/logs/sources", headers=admin_headers).json()
    assert "api_key" not in listed[0]

    events = [
        {"message": "Dec 12 10:00:01 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2"}
    ]
    assert ingest(client, None, events).status_code == 401
    assert ingest(client, "gsk_wrong", events).status_code == 401
    # A user JWT is not accepted as a source key.
    resp = client.post("/api/v1/events/ingest", json={"events": events}, headers=admin_headers)
    assert resp.status_code == 401


def test_ingest_linux_auth_end_to_end(client, admin_headers, es):
    source = create_source(client, admin_headers)
    events = sample_events("linux_auth.log")
    resp = ingest(client, source["api_key"], events)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body == {**body, "status": "stored", "received": 14, "accepted": 14,
                    "duplicates": 0, "failed": 0}  # fmt: skip

    page = client.get("/api/v1/events?outcome=failure&dataset=linux_auth&size=100",
                      headers=admin_headers).json()  # fmt: skip
    assert page["total"] == 8  # 5 SSH failures, invalid user, PAM failure, failed sudo
    doc = page["items"][0]
    assert doc["event"]["dataset_origin"] == "synthetic"
    assert doc["organization"]["id"]
    assert len(doc["log"]["original_sha256"]) == 64

    by_ip = client.get("/api/v1/events?source_ip=203.0.113.50", headers=admin_headers).json()
    assert by_ip["total"] == 7  # 5 SSH failures, invalid user, PAM failure
    text = client.get("/api/v1/events?q=backdoor", headers=admin_headers).json()
    assert text["total"] == 2

    single = client.get(f"/api/v1/events/{doc['event']['id']}", headers=admin_headers)
    assert single.status_code == 200 and single.json()["event"]["id"] == doc["event"]["id"]

    sources = client.get("/api/v1/logs/sources", headers=admin_headers).json()
    assert sources[0]["events_accepted_total"] == 14 and sources[0]["last_seen_at"]


def test_duplicates_and_retries_are_idempotent(client, admin_headers, es):
    source = create_source(client, admin_headers)
    events = sample_events("linux_auth.log")[:3]
    first = ingest(client, source["api_key"], events).json()
    again = ingest(client, source["api_key"], events + [events[0]]).json()
    assert first["accepted"] == 3
    assert again["accepted"] == 0 and again["duplicates"] == 4
    assert client.get("/api/v1/events", headers=admin_headers).json()["total"] == 3


def test_invalid_events_are_recorded_not_dropped(client, admin_headers, es):
    source = create_source(client, admin_headers)
    events = [
        {"message": ACCEPTED},
        {"message": "this is not syslog password=hunter2"},
        {"fields": {"x": 1}},
        {"message": 12345},
    ]
    body = ingest(client, source["api_key"], events).json()
    assert (body["status"], body["accepted"], body["failed"]) == ("partial", 1, 3)
    assert [f["reason"] for f in body["failures"]] == [
        "unparseable", "missing_message", "invalid_schema"]  # fmt: skip

    failures = client.get("/api/v1/logs/failures", headers=admin_headers).json()
    assert failures["total"] == 3
    excerpt = next(f for f in failures["items"] if f["reason"] == "unparseable")["raw_excerpt"]
    assert "hunter2" not in excerpt and "[REDACTED]" in excerpt

    batches = client.get("/api/v1/logs/batches", headers=admin_headers).json()["items"]
    assert batches[0]["status"] == "partial" and batches[0]["failed"] == 3


def test_body_formats_and_limits(client, admin_headers, es):
    source = create_source(client, admin_headers, name="app", source_type="json_app")
    key = source["api_key"]
    events = sample_events("app.ndjson")
    nd = ingest(client, key, events, content_type="ndjson")
    assert nd.status_code == 202 and nd.json()["accepted"] == 4
    arr = client.post("/api/v1/events/ingest", json=events, headers={"X-Sentinel-Source-Key": key})
    assert arr.json()["duplicates"] == 4
    bad = client.post(
        "/api/v1/events/ingest",
        content="{oops",
        headers={"X-Sentinel-Source-Key": key, "Content-Type": "application/json"},
    )
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_json"
    empty = client.post(
        "/api/v1/events/ingest", json={"events": []}, headers={"X-Sentinel-Source-Key": key}
    )
    assert empty.status_code == 400
    too_many = ingest(client, key, [{"message": "x"}] * 1001)
    assert too_many.status_code == 413
    stored = client.get("/api/v1/events?dataset=json_app", headers=admin_headers).json()["items"]
    assert all("hunter2" not in str(doc) for doc in stored)


def test_all_sample_sources_ingest_cleanly(client, admin_headers, es):
    files = {"linux_auth": "linux_auth.log", "linux_syslog": "linux_syslog.log",
             "windows_security": "windows_security.ndjson", "json_app": "app.ndjson",
             "firewall": "firewall.log", "postgresql": "postgresql.log"}  # fmt: skip
    total = 0
    for source_type, filename in files.items():
        src = create_source(client, admin_headers, name=source_type, source_type=source_type)
        events = sample_events(filename)
        body = ingest(client, src["api_key"], events).json()
        assert body["failed"] == 0, (source_type, body["failures"])
        total += body["accepted"]
    end = datetime(2026, 12, 13, tzinfo=UTC).isoformat()
    stats = client.get(
        "/api/v1/events/stats",
        headers=admin_headers,
        params={"start": "2026-12-12T00:00:00+00:00", "end": end},
    ).json()
    assert stats["total"] == total == 38
    assert stats["interval"] == "1h"
    assert sum(b["count"] for b in stats["histogram"]) == total
    assert set(stats["by_dataset"]) == set(files)
    assert stats["top_source_ips"]["203.0.113.50"] >= 8


def test_pagination_with_cursor(client, admin_headers, es):
    source = create_source(client, admin_headers)
    ingest(client, source["api_key"], sample_events("linux_auth.log"))
    seen, cursor = [], None
    while True:
        params = {"size": 5, **({"cursor": cursor} if cursor else {})}
        page = client.get("/api/v1/events", headers=admin_headers, params=params).json()
        seen += [d["event"]["id"] for d in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == 14
    stamps = [
        d["@timestamp"]
        for d in client.get("/api/v1/events?size=14", headers=admin_headers).json()["items"]
    ]
    assert stamps == sorted(stamps, reverse=True)
    bad = client.get("/api/v1/events?cursor=notbase64!!", headers=admin_headers)
    assert bad.status_code == 400


def test_event_permissions_and_tenant_isolation(client, admin_headers, es):
    source = create_source(client, admin_headers)
    ingest(client, source["api_key"], sample_events("linux_auth.log"))
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    assert client.get("/api/v1/events", headers=viewer).json()["total"] == 14
    assert (
        client.post(
            "/api/v1/logs/sources", headers=viewer, json={"name": "x", "source_type": "linux_auth"}
        ).status_code
        == 403
    )

    from app.services import bootstrap

    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other", USER_PASSWORD)
        db.commit()
    other_headers = auth_headers(client, "admin@other.example.com", USER_PASSWORD, org="other")
    assert client.get("/api/v1/events", headers=other_headers).json()["total"] == 0
    assert client.get("/api/v1/logs/sources", headers=other_headers).json() == []
    doc_id = client.get("/api/v1/events?size=1", headers=admin_headers).json()["items"][0]
    assert (
        client.get(f"/api/v1/events/{doc_id['event']['id']}", headers=other_headers).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/logs/sources/{source['id']}/integrity", headers=other_headers
        ).status_code
        == 404
    )


def test_integrity_chain_detects_tampering(client, admin_headers, es):
    source = create_source(client, admin_headers)
    events = sample_events("linux_auth.log")
    for chunk in (events[:5], events[5:10], events[10:]):
        ingest(client, source["api_key"], chunk)
    url = f"/api/v1/logs/sources/{source['id']}/integrity"
    report = client.get(url, headers=admin_headers).json()
    assert report["valid"] is True and report["batches_checked"] == 3

    with SessionLocal() as db:
        middle = db.scalars(
            select(SecurityEventBatch).order_by(SecurityEventBatch.received_at)
        ).all()[1]
        db.execute(update(SecurityEventBatch).where(SecurityEventBatch.id == middle.id)
                   .values(content_sha256="0" * 64))  # fmt: skip
        db.commit()
    broken = client.get(url, headers=admin_headers).json()
    assert broken["valid"] is False and broken["first_broken_batch_id"] == str(middle.id)


def test_key_rotation_and_deactivation(client, admin_headers, es):
    source = create_source(client, admin_headers)
    event = [
        {"message": "Dec 12 10:00:01 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2"}
    ]
    rotated = client.post(f"/api/v1/logs/sources/{source['id']}/rotate-key", headers=admin_headers)
    new_key = rotated.json()["api_key"]
    assert ingest(client, source["api_key"], event).status_code == 401
    assert ingest(client, new_key, event).status_code == 202
    client.patch(
        f"/api/v1/logs/sources/{source['id']}", headers=admin_headers, json={"is_active": False}
    )
    assert ingest(client, new_key, event).status_code == 401


def test_retention_deletes_only_old_events(client, admin_headers, es):
    source = create_source(client, admin_headers, retention_days=30)
    now = datetime.now(UTC)
    old = (now - timedelta(days=40)).isoformat()
    recent = (now - timedelta(days=1)).isoformat()
    line = "{ts} lab sshd[1]: Accepted password for a from 192.0.2.1 port {p} ssh2"
    events = [{"message": line.format(ts="Dec 12 10:00:01", p=i), "timestamp": ts}
              for i, ts in enumerate([old, old, recent])]  # fmt: skip
    assert ingest(client, source["api_key"], events).json()["accepted"] == 3
    resp = client.post(f"/api/v1/logs/sources/{source['id']}/retention", headers=admin_headers)
    assert resp.status_code == 200 and resp.json()["deleted"] == 2
    assert client.get("/api/v1/events", headers=admin_headers).json()["total"] == 1
