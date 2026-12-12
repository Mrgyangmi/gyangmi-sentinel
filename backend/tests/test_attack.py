"""Phase 07: MITRE ATT&CK mapping and coverage against real PostgreSQL (and Elasticsearch for
the alert snapshot). The framework data is a small subset of the official Enterprise ATT&CK
v20.1 STIX bundle, stored as a labelled test fixture (tests/fixtures/attack-enterprise-subset.json).
"""

import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import Alert, AttackTechnique, AttackVersion, AuditLog, RuleTechnique
from app.services import attack, bootstrap
from app.services.detection.default_rules import DEFAULT_RULES
from app.services.detection.runner import run_cycle
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    auth_headers,
    create_source,
    create_user,
    ingest,
)

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "attack-enterprise-subset.json")


def fixture_bytes() -> bytes:
    with open(FIXTURE, "rb") as fh:
        return fh.read()


@pytest.fixture
def framework():
    with SessionLocal() as db:
        version, changed = attack.import_framework(db, fixture_bytes(), "file:fixture")
        assert changed
        return version.version


@pytest.fixture(autouse=True)
def no_settle_delay(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "detection_settle_seconds", 0)


def seed_builtin(client, headers) -> None:
    resp = client.post("/api/v1/rules/seed-defaults", headers=headers)
    assert resp.status_code == 200, resp.text


def rule_by_key(client, headers, key: str) -> dict:
    resp = client.get("/api/v1/rules", headers=headers)
    assert resp.status_code == 200, resp.text
    [rule] = [r for r in resp.json() if r.get("builtin_key") == key]
    return rule


def custom_rule(client, headers, name="Custom rule") -> dict:
    resp = client.post("/api/v1/rules", headers=headers, json={
        "name": name, "severity": "medium",
        "definition": {"type": "match",
                       "selection": {"all": [{"field": "event.action", "value": "x"}]}},
    })  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


def new_incident(client, headers) -> dict:
    resp = client.post("/api/v1/incidents", headers=headers,
                       json={"title": "Suspicious logins", "severity": "high"})  # fmt: skip
    assert resp.status_code == 201, resp.text
    return resp.json()


# --------------------------------------------------------------------------- import


def test_parse_fixture_keeps_matrix_order_and_revocations():
    parsed = attack.parse_bundle(fixture_bytes())
    assert parsed.version == "20.1"
    assert [t.external_id for t in parsed.tactics][:3] == ["TA0043", "TA0042", "TA0001"]
    assert len(parsed.tactics) == 15
    by_id = {t.external_id: t for t in parsed.techniques}
    assert by_id["T1562.001"].revoked and by_id["T1562.001"].revoked_by == "T1685"
    assert by_id["T1070.001"].revoked_by == "T1685.005"
    assert by_id["T1153"].deprecated
    assert by_id["T1110.001"].is_subtechnique and "credential-access" in by_id["T1110"].tactics


@pytest.mark.parametrize(
    "payload, message",
    [
        (b"not json", "not valid JSON"),
        (b'{"type": "x"}', "not a STIX bundle"),
        (b'{"type": "bundle", "objects": []}', "no ATT&CK matrix"),
    ],
)
def test_parse_rejects_bad_files(payload, message):
    with pytest.raises(attack.AttackImportError, match=message):
        attack.parse_bundle(payload)


def test_import_is_idempotent_and_links_parents(org_admin):
    with SessionLocal() as db:
        version, changed = attack.import_framework(db, fixture_bytes(), "file:fixture")
        assert changed and version.is_current
        assert version.tactic_count == 15
        again, changed_again = attack.import_framework(db, fixture_bytes(), "file:fixture")
        assert not changed_again and again.id == version.id
        assert db.scalar(select(AttackVersion).where(AttackVersion.is_current)).id == version.id
        sub = db.scalar(select(AttackTechnique).where(AttackTechnique.external_id == "T1110.001"))
        assert sub.parent_id == "T1110"


def test_official_url_check_only_allows_mitre_repository():
    url = attack.official_url("20.1")
    assert url.startswith("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/")
    assert url.endswith("enterprise-attack-20.1.json")
    for bad in (
        "http://raw.githubusercontent.com/mitre-attack/attack-stix-data/x.json",
        "https://example.com/mitre-attack/attack-stix-data/x.json",
        "https://raw.githubusercontent.com/someone-else/attack-stix-data/x.json",
    ):
        with pytest.raises(attack.AttackImportError):
            attack._check_official(bad)
    with pytest.raises(attack.AttackImportError):
        attack.official_url("20.1; rm -rf /")


def test_cli_imports_file(org_admin, capsys):
    from app.cli import main

    assert main(["attack-import", "--file", FIXTURE]) == 0
    assert "Loaded ATT&CK Enterprise v20.1" in capsys.readouterr().out
    assert main(["attack-import", "--file", FIXTURE]) == 0
    assert "already loaded" in capsys.readouterr().out


def test_status_and_not_loaded_error(client, admin_headers):
    resp = client.get("/api/v1/mitre/status", headers=admin_headers)
    assert resp.status_code == 200 and resp.json()["loaded"] is False
    resp = client.get("/api/v1/mitre/coverage", headers=admin_headers)
    assert resp.status_code == 400
    assert resp.json()["error"] == "attack_not_loaded"
    assert "attack-import" in resp.json()["message"]


# --------------------------------------------------------------------------- browse


def test_tactics_techniques_and_detail(client, admin_headers, framework):
    tactics = client.get("/api/v1/mitre/tactics", headers=admin_headers).json()
    assert tactics[0]["external_id"] == "TA0043" and len(tactics) == 15
    resp = client.get("/api/v1/mitre/techniques", headers=admin_headers,
                      params={"q": "brute", "page_size": 50})  # fmt: skip
    assert [t["external_id"] for t in resp.json()["items"]] == ["T1110"]
    resp = client.get("/api/v1/mitre/techniques", headers=admin_headers,
                      params={"q": "t1110", "page_size": 50})  # fmt: skip
    assert [t["external_id"] for t in resp.json()["items"]] == ["T1110", "T1110.001", "T1110.003"]
    # Revoked and deprecated techniques are not listed.
    all_ids = [t["external_id"] for t in client.get(
        "/api/v1/mitre/techniques", headers=admin_headers, params={"page_size": 100}
    ).json()["items"]]  # fmt: skip
    assert "T1562.001" not in all_ids and "T1153" not in all_ids
    detail = client.get("/api/v1/mitre/techniques/t1110", headers=admin_headers).json()
    assert detail["external_id"] == "T1110"
    assert {s["external_id"] for s in detail["subtechniques"]} >= {"T1110.001", "T1110.003"}
    assert client.get("/api/v1/mitre/techniques/T9999", headers=admin_headers).status_code == 404


# --------------------------------------------------------------------------- rule mappings


def test_builtin_rules_are_mapped(client, admin_headers, framework):
    seed_builtin(client, admin_headers)
    rule = rule_by_key(client, admin_headers, "auth-bruteforce-source")
    assert rule["attack_techniques"] == ["T1110.001"]
    with SessionLocal() as db:
        rows = db.scalars(select(RuleTechnique)).all()
        assert all(r.source == "builtin" for r in rows)
    # Every technique used by a built-in rule exists, is active, and is not revoked.
    with SessionLocal() as db:
        used = sorted({t for r in DEFAULT_RULES for t in r.get("attack", [])})
        assert attack.validate_ids(db, used) == used


def test_rule_mapping_validation_and_audit(client, admin_headers, framework):
    rule = custom_rule(client, admin_headers)
    url = f"/api/v1/rules/{rule['id']}/attack"
    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["t1046", "T1078"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["attack_techniques"] == ["T1046", "T1078"]
    listed = client.get(url, headers=admin_headers).json()
    assert [(t["id"], t["name"]) for t in listed] == [
        ("T1046", "Network Service Discovery"), ("T1078", "Valid Accounts")]  # fmt: skip

    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["T1562.001"]})
    assert resp.status_code == 400
    assert resp.json()["error"] == "revoked_technique"
    assert "T1685" in resp.json()["message"]
    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["T1999"]})
    assert resp.json()["error"] == "unknown_technique"
    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["T1153"]})
    assert resp.json()["error"] == "deprecated_technique"
    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["not-an-id"]})
    assert resp.status_code == 422

    resp = client.put(url, headers=admin_headers, json={"technique_ids": ["T1046"]})
    assert resp.json()["attack_techniques"] == ["T1046"]
    with SessionLocal() as db:
        logs = db.scalars(select(AuditLog).where(AuditLog.action == "attack.rule_mapping")).all()
        assert [log.details["after"] for log in logs] == [["T1046", "T1078"], ["T1046"]]
        assert db.get(RuleTechnique, (rule["id"], "T1046")).source == "analyst"


def test_viewer_cannot_change_mappings(client, admin_headers, framework):
    create_user(client, admin_headers, "viewer@lab.example.com", ["viewer"])
    viewer = auth_headers(client, "viewer@lab.example.com", USER_PASSWORD)
    rule = custom_rule(client, admin_headers)
    resp = client.put(f"/api/v1/rules/{rule['id']}/attack", headers=viewer,
                      json={"technique_ids": ["T1046"]})  # fmt: skip
    assert resp.status_code == 403
    assert client.get("/api/v1/mitre/coverage", headers=viewer).status_code == 200
    incident = new_incident(client, admin_headers)
    resp = client.post(f"/api/v1/incidents/{incident['id']}/attack", headers=viewer,
                       json={"technique_id": "T1110"})  # fmt: skip
    assert resp.status_code == 403


# --------------------------------------------------------------------------- coverage


def test_coverage_states_gaps_and_layer(client, admin_headers, framework):
    rule = custom_rule(client, admin_headers)
    client.put(f"/api/v1/rules/{rule['id']}/attack", headers=admin_headers,
               json={"technique_ids": ["T1110.001", "T1046"]})  # fmt: skip
    data = client.get("/api/v1/mitre/coverage", headers=admin_headers).json()
    cells = {c["id"]: c for col in data["tactics"] for c in col["techniques"]}
    assert cells["T1046"]["state"] == "covered"
    assert cells["T1110"]["state"] == "partial"
    assert cells["T1110"]["subtechniques_covered"] == ["T1110.001"]
    assert cells["T1566"]["state"] == "none"
    assert data["techniques_covered"] == 2
    assert "does not measure" in data["note"]

    gaps = client.get("/api/v1/mitre/gaps", headers=admin_headers,
                      params={"tactic": "initial-access"}).json()  # fmt: skip
    assert "T1566" in [g["id"] for g in gaps] and "T1046" not in [g["id"] for g in gaps]

    # Disabled rules do not count as coverage.
    resp = client.patch(f"/api/v1/rules/{rule['id']}", headers=admin_headers,
                        json={"is_enabled": False})  # fmt: skip
    assert resp.status_code == 200, resp.text
    data = client.get("/api/v1/mitre/coverage", headers=admin_headers).json()
    assert data["techniques_covered"] == 0
    gaps = client.get("/api/v1/mitre/gaps", headers=admin_headers).json()
    assert next(g for g in gaps if g["id"] == "T1046")["rules_disabled"] == 1

    client.patch(f"/api/v1/rules/{rule['id']}", headers=admin_headers, json={"is_enabled": True})
    resp = client.get("/api/v1/mitre/navigator-layer", headers=admin_headers,
                      params={"platform": "Linux"})  # fmt: skip
    layer = resp.json()
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["attack"] == "20"
    assert layer["filters"] == {"platforms": ["Linux"]}
    assert {t["techniqueID"] for t in layer["techniques"]} == {"T1046", "T1110.001"}
    assert "Custom rule" in layer["techniques"][0]["comment"]


def test_platform_filter(client, admin_headers, framework):
    data = client.get("/api/v1/mitre/coverage", headers=admin_headers,
                      params={"platform": "Linux"}).json()  # fmt: skip
    ids = {c["id"] for col in data["tactics"] for c in col["techniques"]}
    assert "T1110" in ids
    assert data["platform"] == "Linux"
    with SessionLocal() as db:
        version = attack.current_version(db)
        assert "Linux" in attack.platforms(db, version)


def test_alert_records_rule_techniques(client, admin_headers, org_admin, framework, es):
    rule = client.post("/api/v1/rules", headers=admin_headers, json={
        "name": "Brute force", "severity": "high",
        "definition": {"type": "threshold", "group_by": ["source.ip"], "threshold": 3,
                       "window_minutes": 10,
                       "selection": {"all": [{"field": "event.outcome", "value": "failure"}]}},
    }).json()  # fmt: skip
    client.put(f"/api/v1/rules/{rule['id']}/attack", headers=admin_headers,
               json={"technique_ids": ["T1110.001"]})  # fmt: skip
    key = create_source(client, admin_headers)["api_key"]
    now = datetime.now(UTC)
    events = [{
        "message": "Dec 12 10:00:00 lab-web-01 sshd[1]: Failed password for root from "
                   "198.51.100.30 port 40000 ssh2",
        "timestamp": (now - timedelta(seconds=i)).isoformat(), "labels": {"synthetic": "true"},
    } for i in range(4)]  # fmt: skip
    assert ingest(client, key, events).status_code == 202
    with SessionLocal() as db:
        run_cycle(db, organization_id=org_admin["org_id"])
        alert = db.scalar(select(Alert).where(Alert.rule_id == rule["id"]))
        assert alert.attack_techniques == ["T1110.001"]
    resp = client.get(f"/api/v1/alerts/{alert.id}", headers=admin_headers)
    assert resp.json()["attack_techniques"] == ["T1110.001"]
    data = client.get("/api/v1/mitre/coverage", headers=admin_headers).json()
    cells = {c["id"]: c for col in data["tactics"] for c in col["techniques"]}
    assert cells["T1110"]["alerts_30d"] == 1
    overview = client.get("/api/v1/dashboard/overview", headers=admin_headers).json()
    assert overview["mitre"]["top_alert_techniques"][0] == {
        "id": "T1110.001", "name": "Password Guessing", "alerts": 1}  # fmt: skip


# --------------------------------------------------------------------------- incidents


def test_incident_techniques(client, admin_headers, framework):
    incident = new_incident(client, admin_headers)
    url = f"/api/v1/incidents/{incident['id']}/attack"
    resp = client.post(url, headers=admin_headers, json={
        "technique_id": "t1110.003", "confidence": "likely", "note": "Many accounts, one source",
    })  # fmt: skip
    assert resp.status_code == 200, resp.text
    [t] = resp.json()["techniques"]
    assert t["technique_id"] == "T1110.003" and t["name"] == "Password Spraying"
    assert t["confidence"] == "likely" and t["mapped_by_name"] == "Lab Admin"

    assert client.post(url, headers=admin_headers,
                       json={"technique_id": "T1110.003"}).status_code == 409  # fmt: skip
    resp = client.post(url, headers=admin_headers, json={"technique_id": "T1070.001"})
    assert resp.json()["error"] == "revoked_technique"
    resp = client.post(url, headers=admin_headers,
                       json={"technique_id": "T1110", "confidence": "proven"})  # fmt: skip
    assert resp.status_code == 422

    timeline = client.get(f"/api/v1/incidents/{incident['id']}/timeline",
                          headers=admin_headers).json()  # fmt: skip
    assert any("ATT&CK T1110.003 recorded (likely)" in i["summary"] for i in timeline)
    report = client.get(f"/api/v1/incidents/{incident['id']}/report.md",
                        headers=admin_headers).text  # fmt: skip
    assert "## MITRE ATT&CK techniques (1)" in report
    assert "T1110.003 Password Spraying: likely" in report

    resp = client.delete(f"{url}/T1110.003", headers=admin_headers)
    assert resp.status_code == 200 and resp.json()["techniques"] == []
    assert client.delete(f"{url}/T1110.003", headers=admin_headers).status_code == 404


def test_tenant_isolation(client, admin_headers, framework):
    rule = custom_rule(client, admin_headers)
    client.put(f"/api/v1/rules/{rule['id']}/attack", headers=admin_headers,
               json={"technique_ids": ["T1046"]})  # fmt: skip
    incident = new_incident(client, admin_headers)
    with SessionLocal() as db:
        other = bootstrap.create_organization(db, "Other", "other")
        bootstrap.create_admin(db, other, "admin@other.example.com", "Other Admin",
                               ADMIN_PASSWORD)  # fmt: skip
        db.commit()
    other_headers = auth_headers(client, "admin@other.example.com", ADMIN_PASSWORD, org="other")
    data = client.get("/api/v1/mitre/coverage", headers=other_headers).json()
    assert data["techniques_covered"] == 0
    assert client.get(f"/api/v1/rules/{rule['id']}/attack",
                      headers=other_headers).status_code == 404  # fmt: skip
    assert client.put(f"/api/v1/rules/{rule['id']}/attack", headers=other_headers,
                      json={"technique_ids": ["T1110"]}).status_code == 404  # fmt: skip
    assert client.post(f"/api/v1/incidents/{incident['id']}/attack", headers=other_headers,
                       json={"technique_id": "T1110"}).status_code == 404  # fmt: skip
    assert client.get("/api/v1/mitre/navigator-layer",
                      headers=other_headers).json()["techniques"] == []  # fmt: skip


def test_fixture_is_labelled():
    with open(FIXTURE, encoding="utf-8") as fh:
        note = json.load(fh)["x_fixture_note"]
    assert note.startswith("TEST FIXTURE") and "MITRE" in note


def test_cli_imports_from_stdin(org_admin, monkeypatch, capsys):
    import io

    from app.cli import main

    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(fixture_bytes())))
    assert main(["attack-import", "--file", "-"]) == 0
    assert "Loaded ATT&CK Enterprise v20.1" in capsys.readouterr().out
