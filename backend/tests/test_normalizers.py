"""Unit tests for normalizers using the synthetic samples (no database or Elasticsearch)."""

import json
from datetime import UTC, datetime

import pytest

from app.schemas.events import RawEvent
from app.services.ingest.common import parse_timestamp, redact, valid_ip
from app.services.ingest.normalizers import NORMALIZERS, NormalizationError
from tests.conftest import sample_events

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


def norm(source_type: str, event: dict):
    return NORMALIZERS[source_type](RawEvent.model_validate(event), NOW)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Dec 12 10:00:01", datetime(2026, 12, 12, 10, 0, 1, tzinfo=UTC)),
        ("2026-12-12T10:06:00.5+09:00", datetime(2026, 12, 12, 1, 6, 0, 500000, tzinfo=UTC)),
        ("2026-12-12 10:50:00.120 UTC", datetime(2026, 12, 12, 10, 50, 0, 120000, tzinfo=UTC)),
        ("2026-12-12T10:20:00Z", datetime(2026, 12, 12, 10, 20, tzinfo=UTC)),
        ("1797071520", datetime.fromtimestamp(1797071520, UTC)),
    ],
)
def test_timestamps_are_normalized_to_utc(value, expected):
    assert parse_timestamp(value, NOW) == expected


def test_syslog_timestamp_in_future_rolls_back_a_year():
    jan_now = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
    assert parse_timestamp("Dec 31 23:59:00", jan_now).year == 2026


def test_ip_validation_and_redaction():
    assert valid_ip("::ffff:192.0.2.1") == "192.0.2.1"
    assert valid_ip("not-an-ip") is None
    assert "hunter2" not in redact('password=hunter2 token: abc "secret": "x"')
    assert "[REDACTED]" in redact("Authorization: Bearer eyJabc.def")


def test_linux_auth_samples():
    results = [norm("linux_auth", e) for e in sample_events("linux_auth.log")]
    ok = results[0]
    assert (ok.action, ok.outcome, ok.user_name, ok.source_ip) == (
        "ssh_login",
        "success",
        "alice",
        "192.0.2.10",
    )
    assert ok.host_name == "lab-web-01" and ok.process_name == "sshd" and ok.process_pid == 2101
    failed = [r for r in results if r.action == "ssh_login" and r.outcome == "failure"]
    assert len(failed) == 5
    assert {r.source_ip for r in failed} == {"203.0.113.50"}
    assert "invalid_user" in failed[0].tags
    sudo_ok, sudo_fail = [r for r in results if r.action == "sudo"]
    assert (sudo_ok.outcome, sudo_ok.target_user, "privileged" in sudo_ok.tags) == (
        "success",
        "root",
        True,
    )
    assert sudo_fail.outcome == "failure" and sudo_fail.user_name == "bob"
    assert any(r.action == "user_created" and r.target_user == "backdoor" for r in results)
    pam = next(r for r in results if r.action == "pam_auth")
    assert (pam.user_name, pam.source_ip) == ("root", "203.0.113.50")
    added = next(r for r in results if r.action == "group_member_added")
    assert added.extra["group"] == "sudo" and "privileged" in added.tags
    iso = results[-1]
    assert iso.timestamp == datetime(2026, 12, 12, 1, 6, 0, 123456, tzinfo=UTC)


def test_windows_security_samples():
    results = [norm("windows_security", e) for e in sample_events("windows_security.ndjson")]
    codes = [r.code for r in results]
    assert codes == ["4625", "4625", "4624", "4672", "4688", "4720", "4732", "1102"]
    fail = results[0]
    assert (fail.outcome, fail.user_name, fail.source_ip, fail.source_port) == (
        "failure",
        "administrator",
        "203.0.113.77",
        52011,
    )
    assert fail.extra["logon_type"] == 3
    proc = results[4]
    assert proc.process_name == "powershell.exe"
    assert "EncodedCommand" in proc.command_line
    assert results[6].target_user == "svc_temp" and "privileged" in results[6].tags
    assert results[7].action == "audit_log_cleared"
    assert all(r.os_family == "windows" and r.host_name == "LAB-WIN-01" for r in results)


def test_json_app_samples():
    results = [norm("json_app", e) for e in sample_events("app.ndjson")]
    assert results[0].category == ["authentication"] and results[0].outcome == "success"
    assert results[1].outcome == "failure" and results[1].source_ip == "203.0.113.90"
    assert results[2].outcome == "failure" and results[2].extra["http_status"] == 403
    assert results[3].user_name == "frank"


def test_firewall_samples():
    results = [norm("firewall", e) for e in sample_events("firewall.log")]
    assert [r.action for r in results] == ["blocked", "blocked", "allowed", "blocked"]
    assert results[0].destination_port == 3389 and results[0].transport == "tcp"
    assert results[3].source_ip == "2001:db8::66"


def test_postgresql_samples():
    results = [norm("postgresql", e) for e in sample_events("postgresql.log")]
    assert [(r.action, r.outcome, r.user_name) for r in results[:3]] == [
        ("db_login", "failure", "app"), ("db_login", "failure", "sa"),
        ("db_login", "success", "app")]  # fmt: skip
    assert results[3].action is None and results[3].log_level == "info"


def test_syslog_samples():
    results = [norm("linux_syslog", e) for e in sample_events("linux_syslog.log")]
    assert results[0].action == "service_state_change"
    assert results[3].log_level == "error"


@pytest.mark.parametrize(
    ("source_type", "event", "reason"),
    [
        ("linux_auth", {"message": "garbage"}, "unparseable"),
        ("linux_auth", {}, "missing_message"),
        ("windows_security", {"fields": {"Computer": "X"}}, "missing_field"),
        ("json_app", {"message": "{not json"}, "invalid_json"),
        ("json_app", {"message": json.dumps({"msg": "no time"})}, "missing_timestamp"),
        ("firewall", {"message": "Dec 12 10:00:00 fw kernel: hello"}, "unparseable"),
        ("json_app", {"message": json.dumps({"time": "yesterday"})}, "invalid_timestamp"),
    ],
)
def test_invalid_events_raise_normalization_error(source_type, event, reason):
    with pytest.raises(NormalizationError) as exc:
        norm(source_type, event)
    assert exc.value.reason == reason
