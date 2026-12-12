"""Source-specific normalizers that map raw logs onto the ECS-aligned Sentinel schema."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from app.schemas.events import RawEvent
from app.services.ingest.agent import normalize_agent
from app.services.ingest.common import (
    NormalizationError,
    Normalized,
    TimestampError,
    parse_syslog,
    parse_timestamp,
    to_int,
    valid_ip,
)
from app.services.ingest.network import normalize_suricata, normalize_zeek


def _timestamp(raw_value: str | None, fallback: str | None, now: datetime) -> tuple[datetime, str]:
    value = raw_value or fallback
    if not value:
        raise NormalizationError("missing_timestamp", "event has no timestamp")
    try:
        return parse_timestamp(value, now), value
    except TimestampError as exc:
        raise NormalizationError("invalid_timestamp", str(exc)) from exc


def _require_message(raw: RawEvent) -> str:
    if not raw.message or not raw.message.strip():
        raise NormalizationError("missing_message", "event has no message")
    return raw.message.strip()


def _apply_host(n: Normalized, raw: RawEvent) -> None:
    if raw.host:
        n.host_name = raw.host.name or n.host_name
        n.host_ip = valid_ip(raw.host.ip) or n.host_ip


# --------------------------------------------------------------------------- Linux auth

_SSH_FAIL = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_OK = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<fail>.*?incorrect password attempts?|user NOT in sudoers) ; )?"
    r"TTY=\S+ ; PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$"
)
_PAM_RHOST = re.compile(r"\brhost=(?P<ip>\S+)")
_PAM_USER = re.compile(r"\buser=(?P<user>\S+)")
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUPADD_MEMBER = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
_SESSION = re.compile(r"session (?P<state>opened|closed) for user (?P<user>[^\s(]+)")


def normalize_linux_auth(raw: RawEvent, now: datetime) -> Normalized:
    line = _require_message(raw)
    parts = parse_syslog(line)
    if parts is None:
        raise NormalizationError("unparseable", "not a syslog-formatted auth line")
    ts, original = _timestamp(raw.timestamp, parts["ts"], now)
    msg = parts["msg"]
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=line,
        host_name=parts["host"],
        os_family="linux",
        process_name=parts["prog"],
        process_pid=to_int(parts["pid"]),
        category=["authentication"],
        type=["info"],
    )
    _apply_host(n, raw)

    if m := _SSH_FAIL.search(msg):
        n.type, n.action, n.outcome = ["start"], "ssh_login", "failure"
        n.user_name, n.source_ip, n.source_port = m["user"], valid_ip(m["ip"]), to_int(m["port"])
        n.extra["auth_method"] = m["method"]
        if "invalid user" in msg:
            n.tags.append("invalid_user")
    elif m := _SSH_OK.search(msg):
        n.type, n.action, n.outcome = ["start"], "ssh_login", "success"
        n.user_name, n.source_ip, n.source_port = m["user"], valid_ip(m["ip"]), to_int(m["port"])
        n.extra["auth_method"] = m["method"]
    elif m := _SSH_INVALID.search(msg):
        n.type, n.action, n.outcome = ["start"], "ssh_invalid_user", "failure"
        n.user_name, n.source_ip = m["user"], valid_ip(m["ip"])
        n.source_port = to_int(m["port"])
        n.tags.append("invalid_user")
    elif parts["prog"] == "sudo" and (m := _SUDO.search(msg)):
        n.category, n.type = ["process", "iam"], ["start"]
        n.action = "sudo"
        n.outcome = "failure" if m["fail"] else "success"
        n.user_name, n.target_user, n.command_line = m["user"], m["target"], m["cmd"].strip()
        if m["target"] == "root":
            n.tags.append("privileged")
    elif "authentication failure" in msg:
        n.type, n.action, n.outcome = ["start"], "pam_auth", "failure"
        rhost, pam_user = _PAM_RHOST.search(msg), _PAM_USER.search(msg)
        n.user_name = pam_user["user"] if pam_user else None
        n.source_ip = valid_ip(rhost["ip"]) if rhost else None
    elif m := _USERADD.search(msg):
        n.category, n.type, n.action, n.outcome = (
            ["iam"],
            ["user", "creation"],
            "user_created",
            "success",
        )
        n.target_user = m["user"]
    elif m := _GROUPADD_MEMBER.search(msg):
        n.category, n.type = ["iam"], ["group", "change"]
        n.action, n.outcome = "group_member_added", "success"
        n.target_user = m["user"]
        n.extra["group"] = m["group"]
        if m["group"] in {"sudo", "wheel", "admin", "root"}:
            n.tags.append("privileged")
    elif m := _SESSION.search(msg):
        n.category = ["session"]
        n.type = ["start"] if m["state"] == "opened" else ["end"]
        n.action, n.outcome = f"session_{m['state']}", "success"
        n.user_name = m["user"]
    return n


# --------------------------------------------------------------------------- Linux syslog


def normalize_linux_syslog(raw: RawEvent, now: datetime) -> Normalized:
    line = _require_message(raw)
    parts = parse_syslog(line)
    if parts is None:
        raise NormalizationError("unparseable", "not a syslog-formatted line")
    ts, original = _timestamp(raw.timestamp, parts["ts"], now)
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=line,
        host_name=parts["host"],
        os_family="linux",
        process_name=parts["prog"],
        process_pid=to_int(parts["pid"]),
        category=["host"],
        type=["info"],
    )
    _apply_host(n, raw)
    lowered = parts["msg"].lower()
    if any(word in lowered for word in ("error", "failed", "failure")):
        n.log_level = "error"
    elif "warn" in lowered:
        n.log_level = "warning"
    if parts["prog"] in {"systemd", "init"} and (
        "Started " in parts["msg"] or "Stopped " in parts["msg"]
    ):
        n.category, n.action = ["process"], "service_state_change"
    return n


# --------------------------------------------------------------------------- Windows Security

_WIN_EVENTS: dict[int, tuple[list[str], list[str], str, str | None]] = {
    4624: (["authentication"], ["start"], "logon", "success"),
    4625: (["authentication"], ["start"], "logon_failed", "failure"),
    4634: (["authentication"], ["end"], "logoff", "success"),
    4648: (["authentication"], ["start"], "explicit_credentials_logon", "success"),
    4672: (["iam"], ["admin"], "special_privileges_assigned", "success"),
    4688: (["process"], ["start"], "process_created", "success"),
    4720: (["iam"], ["user", "creation"], "user_created", "success"),
    4726: (["iam"], ["user", "deletion"], "user_deleted", "success"),
    4732: (["iam"], ["group", "change"], "group_member_added", "success"),
    4740: (["iam"], ["user", "change"], "account_locked_out", "success"),
    1102: (["host"], ["change"], "audit_log_cleared", "success"),
}


def _first(fields: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = fields.get(key)
        if value not in (None, "", "-"):
            return value
    return None


def normalize_windows_security(raw: RawEvent, now: datetime) -> Normalized:
    fields = dict(raw.fields or {})
    if not fields and raw.message:
        try:
            parsed = json.loads(raw.message)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            fields = parsed
    event_data = fields.get("EventData") if isinstance(fields.get("EventData"), dict) else {}
    merged = {**fields, **event_data}
    event_id = to_int(_first(merged, "EventID", "EventId", "event_id"))
    if event_id is None:
        raise NormalizationError("missing_field", "Windows event has no EventID")
    ts, original = _timestamp(
        raw.timestamp, _first(merged, "TimeCreated", "TimeGenerated", "@timestamp"), now
    )
    category, etype, action, outcome = _WIN_EVENTS.get(
        event_id, (["host"], ["info"], f"event_{event_id}", None)
    )
    message = raw.message or str(_first(merged, "Message") or f"Windows Security event {event_id}")
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=message,
        category=list(category),
        type=list(etype),
        action=action,
        outcome=outcome,
        code=str(event_id),
        os_family="windows",
        host_name=_first(merged, "Computer", "Hostname"),
    )
    _apply_host(n, raw)
    n.user_name = _first(merged, "TargetUserName", "SubjectUserName")
    if event_id in (4672, 4688, 4720, 4726, 4732, 1102):
        n.user_name = _first(merged, "SubjectUserName") or n.user_name
        n.target_user = _first(merged, "TargetUserName", "MemberName")
    if event_id == 4732:  # TargetUserName is the group; MemberName is the account added
        n.target_user = _first(merged, "MemberName", "MemberSid")
        n.extra["group"] = _first(merged, "TargetUserName")
    n.source_ip = valid_ip(_first(merged, "IpAddress", "SourceAddress"))
    n.source_port = to_int(_first(merged, "IpPort", "SourcePort"))
    logon_type = to_int(_first(merged, "LogonType"))
    if logon_type is not None:
        n.extra["logon_type"] = logon_type
    if event_id == 4688:
        exe = _first(merged, "NewProcessName")
        n.process_executable = exe
        n.process_name = str(exe).replace("\\", "/").rsplit("/", 1)[-1] if exe else None
        n.command_line = _first(merged, "CommandLine")
        n.process_pid = to_int(_first(merged, "NewProcessId"))
    if event_id in (4672, 4732, 1102):
        n.tags.append("privileged")
    if event_id == 4625:
        status = _first(merged, "Status", "SubStatus")
        if status:
            n.extra["failure_status"] = str(status)
    return n


# --------------------------------------------------------------------------- JSON application

_LEVELS = {"debug", "info", "notice", "warning", "warn", "error", "critical", "fatal"}


def normalize_json_app(raw: RawEvent, now: datetime) -> Normalized:
    fields: dict[str, Any] = dict(raw.fields or {})
    if not fields:
        message = _require_message(raw)
        try:
            parsed = json.loads(message)
        except json.JSONDecodeError as exc:
            raise NormalizationError("invalid_json", f"message is not JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise NormalizationError("invalid_json", "JSON log line must be an object")
        fields = parsed
    ts_value = _first(fields, "@timestamp", "timestamp", "time", "ts")
    ts, original = _timestamp(raw.timestamp, str(ts_value) if ts_value is not None else None, now)
    text = _first(fields, "message", "msg", "event", "action") or raw.message or ""
    level = str(_first(fields, "level", "severity", "log_level") or "").lower() or None
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=str(text),
        category=["web"] if _first(fields, "path", "url", "status") else ["host"],
        type=["info"],
        log_level=level if level in _LEVELS else None,
        host_name=_first(fields, "host", "hostname"),
    )
    _apply_host(n, raw)
    n.user_name = _first(fields, "user", "username", "user_name")
    n.source_ip = valid_ip(_first(fields, "client_ip", "ip", "remote_addr", "source_ip"))
    n.action = _first(fields, "action", "event")
    status = to_int(_first(fields, "status", "status_code"))
    outcome = _first(fields, "outcome", "result")
    if outcome in ("success", "failure"):
        n.outcome = outcome
    elif status is not None:
        n.outcome = "failure" if status >= 400 else "success"
        n.extra["http_status"] = status
    if (action := str(n.action or "").lower()) and ("login" in action or "auth" in action):
        n.category = ["authentication"]
    kept = {k: v for k, v in fields.items() if isinstance(v, (str, int, float, bool))}
    n.extra["app"] = {k: kept[k] for k in list(kept)[:50]}
    return n


# --------------------------------------------------------------------------- Firewall

_KV = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT|LEN|TTL)=(\S*)")
_FW_PREFIX = re.compile(r"^(?:\[[\d. ]+\]\s*)?(?P<prefix>.*?)\s*IN=")


def normalize_firewall(raw: RawEvent, now: datetime) -> Normalized:
    line = _require_message(raw)
    parts = parse_syslog(line)
    body = parts["msg"] if parts else line
    kv = dict(_KV.findall(body))
    if "SRC" not in kv or "DST" not in kv:
        raise NormalizationError("unparseable", "no SRC/DST fields found in firewall line")
    ts, original = _timestamp(raw.timestamp, parts["ts"] if parts else None, now)
    prefix_match = _FW_PREFIX.search(body)
    prefix = (prefix_match["prefix"] if prefix_match else "").strip("[]: ")
    blocked = any(word in prefix.upper() for word in ("BLOCK", "DROP", "REJECT", "DENY"))
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=line,
        category=["network"],
        type=["denied" if blocked else "allowed", "connection"],
        action="blocked" if blocked else "allowed",
        outcome="success",
        host_name=parts["host"] if parts else None,
        os_family="linux",
        process_name=parts["prog"] if parts else None,
    )
    _apply_host(n, raw)
    n.source_ip, n.destination_ip = valid_ip(kv["SRC"]), valid_ip(kv["DST"])
    n.source_port, n.destination_port = to_int(kv.get("SPT")), to_int(kv.get("DPT"))
    n.transport = (kv.get("PROTO") or "").lower() or None
    n.extra["firewall"] = {
        "rule_prefix": prefix or None,
        "in_interface": kv.get("IN") or None,
        "out_interface": kv.get("OUT") or None,
    }
    return n


# --------------------------------------------------------------------------- PostgreSQL

_PG_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [A-Z]{2,5}|[+-]\d{2})?)\s+"
    r"\[(?P<pid>\d+)\]\s*(?:(?P<user>[\w.\[\]-]+)@(?P<db>[\w.-]+)\s+)?"
    r"(?P<level>[A-Z]+):\s+(?P<msg>.*)$",
    re.DOTALL,
)
_PG_AUTH_FAIL = re.compile(r'password authentication failed for user "(?P<user>[^"]+)"')
_PG_NO_ROLE = re.compile(r'role "(?P<user>[^"]+)" does not exist')
_PG_CONN_AUTH = re.compile(r"connection authorized: user=(?P<user>\S+)")


def normalize_postgresql(raw: RawEvent, now: datetime) -> Normalized:
    line = _require_message(raw)
    m = _PG_LINE.match(line)
    if m is None:
        raise NormalizationError("unparseable", "not a PostgreSQL log line")
    ts, original = _timestamp(raw.timestamp, m["ts"], now)
    level = m["level"].lower()
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=line,
        category=["database"],
        type=["info"],
        process_name="postgres",
        process_pid=to_int(m["pid"]),
        user_name=m["user"],
        log_level={"log": "info", "fatal": "critical", "panic": "critical"}.get(level, level),
    )
    _apply_host(n, raw)
    if m["db"]:
        n.extra["database"] = m["db"]
    msg = m["msg"]
    if am := _PG_AUTH_FAIL.search(msg) or _PG_NO_ROLE.search(msg):
        n.category, n.type, n.action, n.outcome = (
            ["authentication", "database"],
            ["start"],
            "db_login",
            "failure",
        )
        n.user_name = am["user"]
    elif am := _PG_CONN_AUTH.search(msg):
        n.category, n.type, n.action, n.outcome = (
            ["authentication", "database"],
            ["start"],
            "db_login",
            "success",
        )
        n.user_name = am["user"]
    return n


NORMALIZERS: dict[str, Callable[[RawEvent, datetime], Normalized]] = {
    "linux_auth": normalize_linux_auth,
    "linux_syslog": normalize_linux_syslog,
    "windows_security": normalize_windows_security,
    "json_app": normalize_json_app,
    "firewall": normalize_firewall,
    "postgresql": normalize_postgresql,
    "zeek": normalize_zeek,
    "suricata": normalize_suricata,
    "agent": normalize_agent,
}

__all__ = ["NORMALIZERS", "NormalizationError"]
