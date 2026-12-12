"""Network sensor normalizers: Zeek JSON logs and Suricata EVE JSON.

Both arrive as one JSON object per line (in ``message``, as Fluent Bit, the agent and the ``ship``
CLI send them) or as a structured ``fields`` object. Only metadata is stored; no packet payloads.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from app.schemas.events import RawEvent
from app.services.ingest.common import (
    NormalizationError,
    Normalized,
    TimestampError,
    parse_timestamp,
    to_int,
    valid_ip,
)

ERROR_DETAILS = {
    "missing_message": "event has no message",
    "invalid_json": "line is not a JSON object",
    "missing_timestamp": "event has no timestamp",
    "invalid_timestamp": "timestamp could not be parsed",
    "not_eve": "JSON object has no event_type (not Suricata EVE)",
}


def _dns_name(value: object) -> str | None:
    """DNS names are case-insensitive: store them lower-case without the trailing dot, so
    exact matching (rules, threat indicators) works regardless of how a client typed them."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().rstrip(".").lower() or None


def _error(reason: str) -> NormalizationError:
    return NormalizationError(reason, ERROR_DETAILS.get(reason, reason))


def _record(raw: RawEvent) -> dict[str, Any]:
    if raw.fields:
        return dict(raw.fields)
    text = (raw.message or "").strip()
    if not text:
        raise _error("missing_message")
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _error("invalid_json") from exc
    if not isinstance(value, dict):
        raise _error("invalid_json")
    return value


def _ts(value: Any, fallback: str | None, now: datetime) -> tuple[datetime, str]:
    if isinstance(value, int | float):  # Zeek default: epoch seconds with fractions
        return datetime.fromtimestamp(float(value), UTC), str(value)
    text = value if isinstance(value, str) and value else fallback
    if not text:
        raise _error("missing_timestamp")
    try:
        return parse_timestamp(text, now), text
    except TimestampError as exc:
        raise _error("invalid_timestamp") from exc


def _sum(*values: Any) -> int | None:
    nums = [n for n in (to_int(v) for v in values) if n is not None]
    return sum(nums) if nums else None


def _host(raw: RawEvent) -> str | None:
    return raw.host.name if raw.host else None


# ------------------------------------------------------------------------------------- Zeek


def _zeek_kind(rec: dict[str, Any], hint: str | None) -> str:
    path = str(rec.get("_path") or hint or "").lower()
    if path:
        return path
    if "query" in rec and ("qtype_name" in rec or "rcode_name" in rec or "trans_id" in rec):
        return "dns"
    if "method" in rec and "uri" in rec:
        return "http"
    if "server_name" in rec or ("version" in rec and "cipher" in rec):
        return "ssl"
    if "note" in rec:
        return "notice"
    if "conn_state" in rec or "orig_bytes" in rec:
        return "conn"
    return "unknown"


_FAILED_CONN_STATES = {"S0", "REJ", "RSTO", "RSTOS0", "RSTR", "SH"}


def normalize_zeek(raw: RawEvent, now: datetime) -> Normalized:
    rec = _record(raw)
    kind = _zeek_kind(rec, (raw.labels or {}).get("zeek_log"))
    ts, original = _ts(rec.get("ts"), raw.timestamp, now)
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=json.dumps(rec, sort_keys=True)[:4096],
        category=["network"],
        type=["connection"],
        action=f"zeek-{kind}",
        source_ip=valid_ip(rec.get("id.orig_h")),
        source_port=to_int(rec.get("id.orig_p")),
        destination_ip=valid_ip(rec.get("id.resp_h")),
        destination_port=to_int(rec.get("id.resp_p")),
        transport=(str(rec.get("proto") or "").lower() or None),
        host_name=_host(raw),
    )
    ecs: dict[str, Any] = {"zeek": {"uid": rec.get("uid"), "log": kind}}
    network: dict[str, Any] = {"community_id": rec.get("community_id")}

    if kind == "conn":
        n.type = ["connection", "end"]
        network["protocol"] = str(rec.get("service") or "").split(",")[0] or None
        network["bytes"] = _sum(rec.get("orig_bytes"), rec.get("resp_bytes"))
        network["packets"] = _sum(rec.get("orig_pkts"), rec.get("resp_pkts"))
        ecs["source"] = {"bytes": to_int(rec.get("orig_bytes")),
                         "packets": to_int(rec.get("orig_pkts"))}  # fmt: skip
        ecs["destination"] = {"bytes": to_int(rec.get("resp_bytes")),
                              "packets": to_int(rec.get("resp_pkts"))}  # fmt: skip
        duration = rec.get("duration")
        if isinstance(duration, int | float):
            ecs["event"] = {"duration": int(duration * 1_000_000_000)}
        ecs["zeek"]["conn_state"] = rec.get("conn_state")
        n.outcome = "failure" if rec.get("conn_state") in _FAILED_CONN_STATES else "success"
    elif kind == "dns":
        n.type = ["protocol", "info"]
        network["protocol"] = "dns"
        answers = rec.get("answers")
        answer_list = (
            [{"data": str(a)} for a in answers][:20] if isinstance(answers, list) else None
        )
        ecs["dns"] = {
            "question": {"name": _dns_name(rec.get("query")), "type": rec.get("qtype_name")},
            "response_code": rec.get("rcode_name"),
            "answers": answer_list,
        }
        n.outcome = "success" if rec.get("rcode_name") in (None, "", "NOERROR") else "failure"
    elif kind == "http":
        n.type = ["protocol", "access"]
        network["protocol"] = "http"
        code = to_int(rec.get("status_code"))
        ecs["url"] = {"domain": _dns_name(rec.get("host")), "path": rec.get("uri")}
        ecs["http"] = {"request": {"method": rec.get("method")},
                       "response": {"status_code": code}}  # fmt: skip
        ecs["user_agent"] = {"original": rec.get("user_agent")}
        n.outcome = None if code is None else ("success" if code < 400 else "failure")
    elif kind == "ssl":
        n.type = ["protocol", "connection"]
        network["protocol"] = "tls"
        ecs["tls"] = {"version": rec.get("version"), "cipher": rec.get("cipher"),
                      "client": {"server_name": _dns_name(rec.get("server_name"))},
                      "established": rec.get("established")}  # fmt: skip
    elif kind == "notice":
        n.category = ["intrusion_detection", "network"]
        n.type = ["info"]
        n.kind = "alert"
        ecs["rule"] = {"name": rec.get("note"), "description": rec.get("msg")}
        n.source_ip = n.source_ip or valid_ip(rec.get("src"))
        n.destination_ip = n.destination_ip or valid_ip(rec.get("dst"))
    ecs["network"] = network
    n.ecs = ecs
    n.tags = ["zeek"]
    return n


# --------------------------------------------------------------------------------- Suricata


def normalize_suricata(raw: RawEvent, now: datetime) -> Normalized:
    rec = _record(raw)
    event_type = str(rec.get("event_type") or "").lower()
    if not event_type:
        raise _error("not_eve")
    ts, original = _ts(rec.get("timestamp"), raw.timestamp, now)
    n = Normalized(
        timestamp=ts,
        original_timestamp=original,
        message=json.dumps(rec, sort_keys=True)[:4096],
        category=["network"],
        type=["info"],
        action=f"suricata-{event_type}",
        source_ip=valid_ip(rec.get("src_ip")),
        source_port=to_int(rec.get("src_port")),
        destination_ip=valid_ip(rec.get("dest_ip")),
        destination_port=to_int(rec.get("dest_port")),
        transport=(str(rec.get("proto") or "").lower() or None),
        host_name=_host(raw) or rec.get("host"),
    )
    network: dict[str, Any] = {
        "protocol": str(rec.get("app_proto") or "").lower() or None,
        "community_id": rec.get("community_id"),
    }
    ecs: dict[str, Any] = {
        "suricata": {
            "event_type": event_type,
            "flow_id": rec.get("flow_id"),
            "in_iface": rec.get("in_iface"),
        },  # fmt: skip
    }

    if event_type == "alert":
        alert = rec.get("alert") or {}
        sid = alert.get("signature_id")
        n.kind = "alert"
        n.category = ["intrusion_detection", "network"]
        n.type = ["denied"] if str(alert.get("action") or "").lower() == "blocked" else ["allowed"]
        n.outcome = "success"
        # Suricata severity: 1 = high, 2 = medium, 3 = low (kept as reported).
        n.severity = to_int(alert.get("severity"))
        n.code = str(sid) if sid is not None else None
        ecs["rule"] = {
            "name": alert.get("signature"),
            "id": str(sid) if sid is not None else None,
            "category": alert.get("category"),
            "version": str(alert.get("rev")) if alert.get("rev") is not None else None,
        }
    elif event_type == "dns":
        dns = rec.get("dns") or {}
        network["protocol"] = "dns"
        n.type = ["protocol", "info"]
        ecs["dns"] = {"question": {"name": _dns_name(dns.get("rrname")), "type": dns.get("rrtype")},
                      "response_code": dns.get("rcode"), "type": dns.get("type")}  # fmt: skip
    elif event_type == "http":
        http = rec.get("http") or {}
        network["protocol"] = "http"
        n.type = ["protocol", "access"]
        ecs["url"] = {"domain": _dns_name(http.get("hostname")), "path": http.get("url")}
        ecs["http"] = {"request": {"method": http.get("http_method")},
                       "response": {"status_code": to_int(http.get("status"))}}  # fmt: skip
        ecs["user_agent"] = {"original": http.get("http_user_agent")}
    elif event_type == "tls":
        tls = rec.get("tls") or {}
        network["protocol"] = "tls"
        n.type = ["protocol", "connection"]
        ecs["tls"] = {
            "version": tls.get("version"),
            "client": {"server_name": _dns_name(tls.get("sni"))},
        }
    elif event_type == "flow":
        flow = rec.get("flow") or {}
        n.type = ["connection", "end"]
        network["bytes"] = _sum(flow.get("bytes_toserver"), flow.get("bytes_toclient"))
        network["packets"] = _sum(flow.get("pkts_toserver"), flow.get("pkts_toclient"))
        ecs["source"] = {"bytes": to_int(flow.get("bytes_toserver")),
                         "packets": to_int(flow.get("pkts_toserver"))}  # fmt: skip
        ecs["destination"] = {"bytes": to_int(flow.get("bytes_toclient")),
                              "packets": to_int(flow.get("pkts_toclient"))}  # fmt: skip
        ecs["suricata"]["flow_state"] = flow.get("state")
    ecs["network"] = network
    n.ecs = ecs
    n.tags = ["suricata"]
    return n
