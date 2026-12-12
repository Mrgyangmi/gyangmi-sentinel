"""Shared helpers for event normalization: timestamps, IPs, redaction."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SYSLOG_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}

# Values that must never be stored in clear text in event documents.
_REDACTIONS = [
    (
        re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)(\s*[=:]\s*)([^\s,;&\"']+)"),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1[REDACTED]"),
    (
        # JSON key/value pairs, also when the JSON is itself escaped inside a string (\").
        re.compile(
            r"(?i)(\\?[\"'](?:password|passwd|secret|token|api_?key|access_key)\\?[\"']"
            r"\s*:\s*\\?[\"'])[^\"'\\]*"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
]


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


_SENSITIVE_KEY = re.compile(r"(?i)(password|passwd|secret|token|api_?key|authorization|cookie)")


def redact_value(value: Any, key: str = "") -> Any:
    """Recursively redact structured data: sensitive keys are masked, strings are scrubbed."""
    if key and _SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, str):
        return redact(value)
    return value


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8", "replace") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def valid_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().strip("[]")
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def to_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


class TimestampError(ValueError):
    pass


def parse_timestamp(value: str, now: datetime | None = None) -> datetime:
    """Parse ISO 8601, RFC 3339 or RFC 3164 (syslog) timestamps and return UTC.

    Naive timestamps are treated as UTC (documented limitation). Syslog timestamps have no
    year: the current year is used, or the previous one if that would be > 1 day in the future.
    """
    now = now or datetime.now(UTC)
    text = value.strip()
    if not text:
        raise TimestampError("empty timestamp")

    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", text)
    if m and m.group(1) in SYSLOG_MONTHS:
        month, day = SYSLOG_MONTHS[m.group(1)], int(m.group(2))
        hh, mm, ss = int(m.group(3)), int(m.group(4)), int(m.group(5))
        try:
            ts = datetime(now.year, month, day, hh, mm, ss, tzinfo=UTC)
        except ValueError as exc:
            raise TimestampError(str(exc)) from exc
        if ts - now > timedelta(days=1):
            ts = ts.replace(year=now.year - 1)
        return ts

    iso = text.replace(" UTC", "+00:00").replace("Z", "+00:00")
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}", iso):
        iso = iso.replace(" ", "T", 1)
    try:
        ts = datetime.fromisoformat(iso)
    except ValueError:
        # Epoch seconds or milliseconds
        if re.fullmatch(r"\d{10}(\.\d+)?", text):
            return datetime.fromtimestamp(float(text), UTC)
        if re.fullmatch(r"\d{13}", text):
            return datetime.fromtimestamp(int(text) / 1000, UTC)
        raise TimestampError(f"unrecognized timestamp format: {text[:40]}") from None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


class NormalizationError(ValueError):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


@dataclass
class Normalized:
    """Result of normalizing one raw event (before tenant/source metadata is added)."""

    timestamp: datetime
    original_timestamp: str
    message: str
    category: list[str] = field(default_factory=lambda: ["host"])
    type: list[str] = field(default_factory=lambda: ["info"])
    action: str | None = None
    outcome: str | None = None
    code: str | None = None
    severity: int | None = None
    host_name: str | None = None
    host_ip: str | None = None
    os_family: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    transport: str | None = None
    user_name: str | None = None
    target_user: str | None = None
    process_name: str | None = None
    process_pid: int | None = None
    process_executable: str | None = None
    command_line: str | None = None
    log_level: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    # Overrides the source type as event.dataset (agent sources carry several log types).
    dataset: str | None = None
    # ECS event.kind; "alert" for IDS alerts, "event" otherwise.
    kind: str | None = None
    # Further ECS-aligned fields (dns, url, http, tls, rule, file, network.bytes, ...),
    # deep-merged into the stored document.
    ecs: dict[str, Any] = field(default_factory=dict)


SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"|(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s"
    r"(?P<msg>.*)$",
    re.DOTALL,
)


def parse_syslog(line: str) -> dict[str, str] | None:
    m = SYSLOG_RE.match(line.strip())
    return m.groupdict() if m else None
