def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_ready_checks_database(client):
    resp = client.get("/ready")
    body = resp.json()
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["elasticsearch"] in ("ok", "unavailable")
    expected = 200 if body["checks"]["elasticsearch"] == "ok" else 503
    assert resp.status_code == expected


def test_security_headers_and_request_id(client):
    resp = client.get("/health", headers={"X-Request-ID": "abc123"})
    assert resp.headers["X-Request-ID"] == "abc123"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]


def test_openapi_lists_versioned_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/users" in paths
    assert "/api/v1/audit-logs" in paths
    assert "/api/v1/events/ingest" in paths
    assert "/api/v1/logs/sources" in paths
