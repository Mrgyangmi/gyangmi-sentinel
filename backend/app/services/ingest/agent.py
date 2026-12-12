"""Normalizer for events sent by the Gyangmi Sentinel agent.

The agent sends three kinds of events, told apart by ``fields.kind``:

* ``log``: one line from a log file the agent tails; ``fields.log_type`` names the parser
  (linux_auth, linux_syslog, json_app, firewall, postgresql, zeek, suricata). The line is parsed
  by that normalizer and stored under that dataset, so existing rules apply unchanged.
* ``fim``: a file-integrity change (created, modified, deleted, metadata) with SHA-256 hashes.
* ``process``: metadata of a process that started since the last snapshot (no memory contents).

The server overwrites ``host`` with the enrolled endpoint's identity before this runs, so an
agent cannot report events for another machine.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.schemas.events import RawEvent
from app.services.ingest.common import (
    NormalizationError,
    Normalized,
    TimestampError,
    parse_timestamp,
    to_int,
)

LOG_TYPES = ("linux_auth", "linux_syslog", "json_app", "firewall", "postgresql", "zeek", "suricata")
FIM_CHANGES = {
    "created": (["creation"], "file-created"),
    "modified": (["change"], "file-modified"),
    "deleted": (["deletion"], "file-deleted"),
    "metadata": (["change"], "file-metadata-changed"),
}


def _ts(raw: RawEvent, now: datetime) -> tuple[datetime, str]:
    if not raw.timestamp:
        raise NormalizationError("missing_timestamp", "agent event has no timestamp")
    try:
        return parse_timestamp(raw.timestamp, now), raw.timestamp
    except TimestampError as exc:
        raise NormalizationError("invalid_timestamp", str(exc)) from exc


def _str(fields: dict[str, Any], key: str, limit: int = 1024) -> str | None:
    value = fields.get(key)
    return str(value)[:limit] if value not in (None, "") else None


def normalize_agent(raw: RawEvent, now: datetime) -> Normalized:
    fields = raw.fields or {}
    kind = fields.get("kind")
    if kind == "log":
        return _log(raw, fields, now)
    if kind == "fim":
        return _fim(raw, fields, now)
    if kind == "process":
        return _process(raw, fields, now)
    if kind == "status":
        return _status(raw, fields, now)
    raise NormalizationError("unknown_agent_event", f"unknown agent event kind: {kind!r}")


def _log(raw: RawEvent, fields: dict[str, Any], now: datetime) -> Normalized:
    from app.services.ingest.normalizers import NORMALIZERS  # avoid an import cycle

    log_type = fields.get("log_type")
    if log_type not in LOG_TYPES:
        raise NormalizationError("unknown_log_type", f"log_type must be one of {LOG_TYPES}")
    # Prefer the time written in the line; the agent's read time is only a fallback for lines
    # that carry none.
    inner = RawEvent(message=raw.message, labels=raw.labels)
    try:
        n = NORMALIZERS[log_type](inner, now)
    except NormalizationError as exc:
        if exc.reason != "missing_timestamp" or not raw.timestamp:
            raise
        inner = RawEvent(message=raw.message, timestamp=raw.timestamp, labels=raw.labels)
        n = NORMALIZERS[log_type](inner, now)
    if raw.host and raw.host.name:  # the enrolled endpoint, not a name inside the log line
        if n.host_name and n.host_name != raw.host.name:
            n.extra["log_host"] = n.host_name
        n.host_name = raw.host.name
    n.dataset = log_type
    n.ecs.setdefault("log", {})["file"] = {"path": _str(fields, "path")}
    return n


def _fim(raw: RawEvent, fields: dict[str, Any], now: datetime) -> Normalized:
    path = _str(fields, "path", 4096)
    change = fields.get("change")
    if not path or change not in FIM_CHANGES:
        raise NormalizationError("invalid_fim_event", "fim events need path and a known change")
    ts, original = _ts(raw, now)
    types, action = FIM_CHANGES[change]
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=f"File {change}: {path}",
        category=["file"],
        type=types,
        action=action,
        outcome="success",
        host_name=raw.host.name if raw.host else None,
        dataset="agent.fim",
    )
    n.ecs = {
        "file": {
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "directory": path.rsplit("/", 1)[0] or "/",
            "size": to_int(fields.get("size")),
            "mode": _str(fields, "mode", 8),
            "uid": _str(fields, "uid", 16),
            "gid": _str(fields, "gid", 16),
            "mtime": _str(fields, "mtime", 64),
            "hash": {"sha256": _str(fields, "sha256", 64)},
        },
        "sentinel": {
            "fim": {"previous_sha256": _str(fields, "previous_sha256", 64), "change": change}
        },  # fmt: skip
    }
    n.tags = ["fim"]
    return n


def _process(raw: RawEvent, fields: dict[str, Any], now: datetime) -> Normalized:
    pid = to_int(fields.get("pid"))
    name = _str(fields, "name", 256)
    if pid is None or not name:
        raise NormalizationError("invalid_process_event", "process events need pid and name")
    ts, original = _ts(raw, now)
    command_line = _str(fields, "command_line", 4096)
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=f"Process observed: {name} (pid {pid})",
        category=["process"],
        type=["start"],
        action="process-observed",
        outcome="success",
        host_name=raw.host.name if raw.host else None,
        user_name=_str(fields, "user", 256),
        process_name=name,
        process_pid=pid,
        process_executable=_str(fields, "executable", 4096),
        command_line=command_line,
        dataset="agent.process",
    )
    n.ecs = {"process": {"parent": {"pid": to_int(fields.get("ppid"))},
                         "start": _str(fields, "start_time", 64)}}  # fmt: skip
    n.tags = ["process"]
    return n


STATUS_ACTIONS = {
    "endpoint-enrolled": (["start"], "Endpoint enrolled"),
    "endpoint-online": (["start"], "Endpoint agent reporting again"),
    "endpoint-offline": (["end"], "Endpoint agent stopped reporting"),
    "endpoint-revoked": (["end"], "Endpoint agent key revoked"),
}


def _status(raw: RawEvent, fields: dict[str, Any], now: datetime) -> Normalized:
    """Created by the server only (the agent API refuses this kind from agents)."""
    action = fields.get("action")
    if action not in STATUS_ACTIONS:
        raise NormalizationError("invalid_status_event", f"unknown status action {action!r}")
    ts, original = _ts(raw, now)
    types, text = STATUS_ACTIONS[action]
    host = raw.host.name if raw.host else None
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=f"{text}: {host}" + (f" ({fields['detail']})" if fields.get("detail") else ""),
        category=["host"],
        type=types,
        action=action,
        outcome="success",
        host_name=host,
        dataset="agent.status",
    )
    n.tags = ["agent-status"]
    return n
