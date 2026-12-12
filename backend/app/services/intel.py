"""Threat intelligence: indicator parsing, storage, feeds and the lookup used for matching.

Every indicator keeps its source, confidence and expiry. Indicators from feeds start as
*unverified*: a feed listing a value is not proof that the value is malicious, and an event that
contains it is a lead for an analyst, not a confirmed compromise.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import bad_request, conflict, not_found
from app.models import ThreatFeed, ThreatIndicator
from app.models.intel import INDICATOR_CATEGORIES, INDICATOR_TYPES
from app.services import audit
from app.services.principal import Principal

MANUAL_SOURCE = "manual"
_HEX = re.compile(r"^[0-9a-f]+$")
_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
)
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

# Event fields compared with each indicator family.
MATCH_FIELDS: dict[str, list[str]] = {
    "ip": ["source.ip", "destination.ip", "host.ip"],
    "domain": ["dns.question.name", "url.domain", "tls.client.server_name"],
    "url": ["url.full", "url.original"],
    "hash": ["file.hash.sha256", "file.hash.sha1", "file.hash.md5", "process.hash.sha256"],
}
TYPE_FAMILY = {
    "ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url",
    "sha256": "hash", "sha1": "hash", "md5": "hash",
}  # fmt: skip


# ------------------------------------------------------------------ parsing


def refang(value: str) -> str:
    """Undo common defanging: hxxp://evil[.]example → http://evil.example."""
    v = value.strip().strip("\"'")
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def classify(raw: str) -> tuple[str, str] | None:
    """Return (type, normalized value), or None if the value is not a supported indicator."""
    v = refang(raw)
    if not v or len(v) > 1000 or any(c.isspace() for c in v):
        return None
    low = v.lower()
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(v)
        if not parsed.hostname:
            return None
        return "url", urllib.parse.urlunsplit(
            (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, "")
        )
    try:
        ip = ipaddress.ip_address(v)
        return ("ipv4" if ip.version == 4 else "ipv6"), ip.compressed
    except ValueError:
        pass
    if _HEX.match(low) and len(low) in _HASH_LENGTHS:
        return _HASH_LENGTHS[len(low)], low
    domain = low.rstrip(".")
    if _DOMAIN.match(domain):
        return "domain", domain
    return None


def normalize(type_: str, raw: str) -> str:
    found = classify(raw)
    if found is None or found[0] != type_:
        raise bad_request(f"'{raw[:100]}' is not a valid {type_} indicator", "invalid_indicator")
    return found[1]


@dataclass
class Parsed:
    type: str
    value: str
    confidence: int | None = None
    category: str | None = None
    description: str = ""


@dataclass
class ParseResult:
    items: list[Parsed] = field(default_factory=list)
    skipped: int = 0
    errors: list[str] = field(default_factory=list)


def _int(value: Any) -> int | None:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return n if 0 <= n <= 100 else None


def parse_indicators(text: str, fmt: str = "text", default_type: str | None = None) -> ParseResult:
    """Parse a feed or pasted list. `text`: one value per line (comments start with #, ; or //;
    only the first token of a line is used). `csv`: a header row with a `value` (or `indicator`)
    column and optional `type`, `confidence`, `category`, `description` columns."""
    limit = get_settings().intel_feed_max_indicators
    result = ParseResult()
    seen: set[tuple[str, str]] = set()

    def add(raw: str, row: dict[str, Any] | None, line_no: int) -> None:
        found = classify(raw)
        wanted = (row or {}).get("type") or default_type
        if found is None or (wanted and found[0] != wanted):
            result.skipped += 1
            if len(result.errors) < 20:
                result.errors.append(f"line {line_no}: '{raw[:80]}' is not a valid indicator")
            return
        if found in seen:
            return
        seen.add(found)
        category = (row or {}).get("category")
        result.items.append(
            Parsed(
                type=found[0],
                value=found[1],
                confidence=_int((row or {}).get("confidence")),
                category=category if category in INDICATOR_CATEGORIES else None,
                description=str((row or {}).get("description") or "")[:1000],
            )
        )

    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        fields = {(f or "").strip().lower(): f for f in reader.fieldnames or []}
        key = fields.get("value") or fields.get("indicator")
        if key is None:
            result.errors.append("CSV needs a 'value' or 'indicator' column")
            return result
        for n, row in enumerate(reader, start=2):
            clean = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            add(clean.get("value") or clean.get("indicator") or "", clean, n)
            if len(result.items) >= limit:
                break
    else:
        for n, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            add(line.split()[0].split(",")[0], None, n)
            if len(result.items) >= limit:
                break
    return result


# ------------------------------------------------------------------ storage


def upsert(
    db: Session,
    org_id: uuid.UUID,
    items: list[Parsed],
    *,
    source_key: str,
    source_name: str,
    feed_id: uuid.UUID | None,
    default_confidence: int,
    default_category: str,
    expires_at: datetime | None,
    actor: uuid.UUID | None,
    now: datetime,
) -> tuple[int, int]:
    """Insert new indicators or refresh existing ones (last_seen, expiry). Analyst review
    (status, review note) is never overwritten by a feed update. Returns (added, refreshed)."""
    added = refreshed = 0
    for start in range(0, len(items), 1000):
        chunk = items[start : start + 1000]
        rows = [
            {
                "id": uuid.uuid4(),
                "organization_id": org_id,
                "type": p.type,
                "value": p.value,
                "source_key": source_key,
                "feed_id": feed_id,
                "source_name": source_name,
                "confidence": p.confidence if p.confidence is not None else default_confidence,
                "category": p.category or default_category,
                "status": "unverified",
                "description": p.description,
                "tags": [],
                "first_seen": now,
                "last_seen": now,
                "expires_at": expires_at,
                "hit_count": 0,
                "review_note": "",
                "created_by": actor,
            }
            for p in chunk
        ]
        stmt = insert(ThreatIndicator).values(rows)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_threat_indicators_organization_id_type_value_source_key",
            set_={
                "last_seen": stmt.excluded.last_seen,
                "expires_at": stmt.excluded.expires_at,
                "source_name": stmt.excluded.source_name,
                "updated_at": now,
            },
        ).returning(ThreatIndicator.first_seen)
        for (first_seen,) in db.execute(stmt):
            if first_seen == now:
                added += 1
            else:
                refreshed += 1
    return added, refreshed


def _audit(db: Session, p: Principal, action: str, target_type: str, target: Any, **details: Any):
    audit.record(
        db, organization_id=p.organization_id, actor_user_id=p.user_id, action=action,
        target_type=target_type, target_id=target, details=details, ip_address=p.ip_address,
    )  # fmt: skip


def active_filter(stmt: Select, now: datetime) -> Select:
    return stmt.where(
        ThreatIndicator.status != "false_positive",
        (ThreatIndicator.expires_at.is_(None)) | (ThreatIndicator.expires_at > now),
    )


def list_indicators(
    db: Session,
    principal: Principal,
    *,
    type_: str | None,
    status: str | None,
    state: str | None,
    q: str | None,
    feed_id: uuid.UUID | None,
    offset: int,
    limit: int,
) -> tuple[list[ThreatIndicator], int]:
    now = datetime.now(UTC)
    stmt = select(ThreatIndicator).where(
        ThreatIndicator.organization_id == principal.organization_id
    )
    if type_:
        stmt = stmt.where(ThreatIndicator.type == type_)
    if status:
        stmt = stmt.where(ThreatIndicator.status == status)
    if state == "active":
        stmt = active_filter(stmt, now)
    elif state == "expired":
        stmt = stmt.where(ThreatIndicator.expires_at <= now)
    elif state == "hit":
        stmt = stmt.where(ThreatIndicator.hit_count > 0)
    if feed_id:
        stmt = stmt.where(ThreatIndicator.feed_id == feed_id)
    if q:
        found = classify(q)
        term = found[1] if found else q.strip().lower()
        stmt = stmt.where(
            ThreatIndicator.value.ilike(f"%{term.replace('%', '').replace('_', '')}%")
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = [ThreatIndicator.last_hit_at.desc().nulls_last(), ThreatIndicator.last_seen.desc()]
    items = db.scalars(stmt.order_by(*order).offset(offset).limit(limit)).all()
    return list(items), total


def get_indicator(db: Session, principal: Principal, indicator_id: uuid.UUID) -> ThreatIndicator:
    ind = db.get(ThreatIndicator, indicator_id)
    if ind is None or ind.organization_id != principal.organization_id:
        raise not_found("Indicator not found")
    return ind


def create_indicator(db: Session, principal: Principal, data: Any) -> ThreatIndicator:
    if data.type not in INDICATOR_TYPES:
        raise bad_request("Unknown indicator type")
    value = normalize(data.type, data.value)
    exists = db.scalar(
        select(ThreatIndicator.id).where(
            ThreatIndicator.organization_id == principal.organization_id,
            ThreatIndicator.type == data.type,
            ThreatIndicator.value == value,
            ThreatIndicator.source_key == MANUAL_SOURCE,
        )
    )
    if exists:
        raise conflict("This indicator was already added manually")
    now = datetime.now(UTC)
    ind = ThreatIndicator(
        organization_id=principal.organization_id,
        type=data.type,
        value=value,
        source_key=MANUAL_SOURCE,
        source_name=data.source_name or "Manual entry",
        confidence=data.confidence,
        category=data.category,
        status=data.status,
        description=data.description,
        tags=data.tags,
        first_seen=now,
        last_seen=now,
        expires_at=now + timedelta(days=data.expires_in_days) if data.expires_in_days else None,
        created_by=principal.user_id,
    )
    if data.status != "unverified":
        ind.reviewed_by, ind.reviewed_at = principal.user_id, now
    db.add(ind)
    db.flush()
    _audit(db, principal, "intel.indicator.create", "threat_indicator", ind.id,
           type=ind.type, value=ind.value, status=ind.status)  # fmt: skip
    db.commit()
    return ind


def import_indicators(db: Session, principal: Principal, data: Any) -> dict[str, Any]:
    parsed = parse_indicators(data.text, data.format, data.type)
    now = datetime.now(UTC)
    expires = now + timedelta(days=data.expires_in_days) if data.expires_in_days else None
    added, refreshed = upsert(
        db, principal.organization_id, parsed.items, source_key=MANUAL_SOURCE,
        source_name=data.source_name, feed_id=None, default_confidence=data.confidence,
        default_category=data.category, expires_at=expires, actor=principal.user_id, now=now,
    )  # fmt: skip
    _audit(
        db, principal, "intel.indicator.import", "threat_indicator", None,
        source=data.source_name, added=added, refreshed=refreshed, skipped=parsed.skipped,
    )  # fmt: skip
    db.commit()
    return {"added": added, "refreshed": refreshed, "skipped": parsed.skipped,
            "errors": parsed.errors}  # fmt: skip


def update_indicator(
    db: Session, principal: Principal, indicator_id: uuid.UUID, data: Any
) -> ThreatIndicator:
    ind = get_indicator(db, principal, indicator_id)
    changes = data.model_dump(exclude_unset=True)
    now = datetime.now(UTC)
    if "expires_in_days" in changes:
        days = changes.pop("expires_in_days")
        ind.expires_at = now + timedelta(days=days) if days else None
        changes["expires_at"] = ind.expires_at.isoformat() if ind.expires_at else None
    for key in ("confidence", "category", "description", "tags"):
        if key in changes:
            setattr(ind, key, changes[key])
    _audit(db, principal, "intel.indicator.update", "threat_indicator", ind.id, **changes)
    db.commit()
    return ind


def review_indicator(
    db: Session, principal: Principal, indicator_id: uuid.UUID, status: str, note: str
) -> ThreatIndicator:
    ind = get_indicator(db, principal, indicator_id)
    if status == "false_positive" and len(note.strip()) < 3:
        raise bad_request("Explain why the indicator is a false positive", "note_required")
    old = ind.status
    ind.status, ind.review_note = status, note
    ind.reviewed_by, ind.reviewed_at = principal.user_id, datetime.now(UTC)
    _audit(db, principal, "intel.indicator.review", "threat_indicator", ind.id,
           value=ind.value, from_status=old, to_status=status, note=note)  # fmt: skip
    db.commit()
    return ind


def delete_indicator(db: Session, principal: Principal, indicator_id: uuid.UUID) -> None:
    ind = get_indicator(db, principal, indicator_id)
    if ind.source_key != MANUAL_SOURCE:
        raise bad_request(
            "Indicators from a feed are removed by the feed; mark it a false positive instead",
            "feed_indicator",
        )
    _audit(db, principal, "intel.indicator.delete", "threat_indicator", ind.id,
           type=ind.type, value=ind.value)  # fmt: skip
    db.delete(ind)
    db.commit()


def stats(db: Session, principal: Principal) -> dict[str, Any]:
    org = principal.organization_id
    now = datetime.now(UTC)
    base = select(func.count()).select_from(ThreatIndicator)
    org_filter = ThreatIndicator.organization_id == org
    total = db.scalar(base.where(org_filter)) or 0
    active = db.scalar(active_filter(base.where(org_filter), now)) or 0
    expired = db.scalar(base.where(org_filter, ThreatIndicator.expires_at <= now)) or 0
    by_type = dict(
        db.execute(
            active_filter(
                select(ThreatIndicator.type, func.count()).where(org_filter), now
            ).group_by(ThreatIndicator.type)
        ).all()
    )
    by_status = dict(
        db.execute(
            select(ThreatIndicator.status, func.count())
            .where(org_filter)
            .group_by(ThreatIndicator.status)
        ).all()
    )
    with_hits = db.scalar(base.where(org_filter, ThreatIndicator.hit_count > 0)) or 0
    feeds = db.scalars(select(ThreatFeed).where(ThreatFeed.organization_id == org)).all()
    return {
        "total": total,
        "active": active,
        "expired": expired,
        "with_hits": with_hits,
        "by_type": by_type,
        "by_status": {
            s: by_status.get(s, 0) for s in ("unverified", "confirmed", "false_positive")
        },
        "feeds": len(feeds),
        "feeds_failing": sum(1 for f in feeds if f.last_error),
    }


# ------------------------------------------------------------------ feeds


class FeedError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise FeedError(f"the feed URL redirects ({code}); use the final URL instead")


def check_feed_url(url: str, resolve: bool = True) -> None:
    """https only, and only public addresses: an analyst must not be able to make the server
    fetch internal services (SSRF). The lab setting relaxes both checks."""
    insecure = get_settings().intel_feed_allow_insecure
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" and not (insecure and parsed.scheme == "http"):
        raise FeedError("feed URLs must use https")
    if not parsed.hostname or parsed.username or parsed.password:
        raise FeedError("feed URL needs a host name and no credentials in the URL")
    if insecure or not resolve:
        return
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise FeedError(f"cannot resolve {parsed.hostname}") from exc
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise FeedError("feed URL resolves to a private or local address")


def download(url: str) -> str:
    settings = get_settings()
    check_feed_url(url)
    opener = urllib.request.build_opener(_NoRedirect())
    # Scheme checked above (https, or http in the lab setting only).
    request = urllib.request.Request(url, headers={"User-Agent": "GyangmiSentinel-intel/1"})  # noqa: S310
    try:
        with opener.open(request, timeout=settings.intel_feed_timeout_seconds) as resp:  # noqa: S310
            data = resp.read(settings.intel_feed_max_bytes + 1)
    except FeedError:
        raise
    except urllib.error.HTTPError as exc:
        raise FeedError(f"the feed server answered {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FeedError(f"cannot download the feed: {exc}") from exc
    if len(data) > settings.intel_feed_max_bytes:
        raise FeedError(f"the feed is larger than {settings.intel_feed_max_bytes} bytes")
    return data.decode("utf-8", errors="replace")


def refresh_feed(db: Session, feed: ThreatFeed, now: datetime | None = None) -> dict[str, Any]:
    """Download, parse and store one feed. Errors are recorded on the feed, not raised."""
    now = now or datetime.now(UTC)
    feed.last_fetch_at = now
    try:
        text = download(feed.url)
        parsed = parse_indicators(text, feed.format, feed.default_type)
        if not parsed.items:
            raise FeedError("no valid indicators found in the feed")
        added, refreshed = upsert(
            db, feed.organization_id, parsed.items, source_key=f"feed:{feed.id}",
            source_name=feed.name, feed_id=feed.id, default_confidence=feed.default_confidence,
            default_category=feed.default_category,
            expires_at=now + timedelta(days=feed.ttl_days), actor=None, now=now,
        )  # fmt: skip
        feed.last_success_at, feed.last_error = now, None
        feed.last_count = len(parsed.items)
        result = {"ok": True, "added": added, "refreshed": refreshed, "skipped": parsed.skipped}
    except FeedError as exc:
        feed.last_error = str(exc)[:500]
        result = {"ok": False, "error": feed.last_error}
    db.commit()
    return result


def refresh_due_feeds(db: Session, now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    feeds = db.scalars(select(ThreatFeed).where(ThreatFeed.is_enabled.is_(True))).all()
    count = 0
    for feed in feeds:
        due = (
            feed.last_fetch_at is None
            or feed.last_fetch_at + timedelta(hours=feed.interval_hours) <= now
        )
        if due:
            refresh_feed(db, feed, now)
            count += 1
    return count


def get_feed(db: Session, principal: Principal, feed_id: uuid.UUID) -> ThreatFeed:
    feed = db.get(ThreatFeed, feed_id)
    if feed is None or feed.organization_id != principal.organization_id:
        raise not_found("Feed not found")
    return feed


def list_feeds(db: Session, principal: Principal) -> list[tuple[ThreatFeed, int]]:
    counts = dict(
        db.execute(
            select(ThreatIndicator.feed_id, func.count())
            .where(ThreatIndicator.organization_id == principal.organization_id)
            .group_by(ThreatIndicator.feed_id)
        ).all()
    )
    feeds = db.scalars(
        select(ThreatFeed)
        .where(ThreatFeed.organization_id == principal.organization_id)
        .order_by(ThreatFeed.name)
    ).all()
    return [(f, counts.get(f.id, 0)) for f in feeds]


def create_feed(db: Session, principal: Principal, data: Any) -> ThreatFeed:
    try:
        check_feed_url(data.url, resolve=False)
    except FeedError as exc:
        raise bad_request(str(exc), "invalid_feed_url") from exc
    exists = db.scalar(
        select(ThreatFeed.id).where(
            ThreatFeed.organization_id == principal.organization_id, ThreatFeed.name == data.name
        )
    )
    if exists:
        raise conflict("A feed with this name already exists")
    feed = ThreatFeed(organization_id=principal.organization_id, created_by=principal.user_id,
                      **data.model_dump())  # fmt: skip
    db.add(feed)
    db.flush()
    _audit(db, principal, "intel.feed.create", "threat_feed", feed.id, name=feed.name, url=feed.url)
    db.commit()
    return feed


def update_feed(db: Session, principal: Principal, feed_id: uuid.UUID, data: Any) -> ThreatFeed:
    feed = get_feed(db, principal, feed_id)
    changes = data.model_dump(exclude_unset=True)
    if "url" in changes:
        try:
            check_feed_url(changes["url"], resolve=False)
        except FeedError as exc:
            raise bad_request(str(exc), "invalid_feed_url") from exc
    for key, value in changes.items():
        setattr(feed, key, value)
    _audit(db, principal, "intel.feed.update", "threat_feed", feed.id, **changes)
    db.commit()
    return feed


def delete_feed(db: Session, principal: Principal, feed_id: uuid.UUID) -> None:
    """Deleting a feed removes its indicators (they came only from it)."""
    feed = get_feed(db, principal, feed_id)
    _audit(db, principal, "intel.feed.delete", "threat_feed", feed.id, name=feed.name)
    db.delete(feed)
    db.commit()


# ------------------------------------------------------------------ matching support


@dataclass
class IndicatorRef:
    ids: list[str]
    type: str
    confidence: int
    status: str
    categories: list[str]
    sources: list[str]


def indicator_index(
    db: Session,
    org_id: uuid.UUID,
    *,
    types: list[str],
    min_confidence: int,
    include_unverified: bool,
    now: datetime,
) -> dict[str, dict[str, IndicatorRef]]:
    """family ('ip', 'domain', 'url', 'hash') → value → merged indicator info."""
    stmt = active_filter(
        select(
            ThreatIndicator.id, ThreatIndicator.type, ThreatIndicator.value,
            ThreatIndicator.confidence, ThreatIndicator.status, ThreatIndicator.category,
            ThreatIndicator.source_name,
        ).where(
            ThreatIndicator.organization_id == org_id,
            ThreatIndicator.type.in_(types),
            ThreatIndicator.confidence >= min_confidence,
        ),
        now,
    )  # fmt: skip
    if not include_unverified:
        stmt = stmt.where(ThreatIndicator.status == "confirmed")
    index: dict[str, dict[str, IndicatorRef]] = {}
    for row in db.execute(stmt):
        family = index.setdefault(TYPE_FAMILY[row.type], {})
        ref = family.get(row.value)
        if ref is None:
            family[row.value] = IndicatorRef(
                ids=[str(row.id)], type=row.type, confidence=row.confidence, status=row.status,
                categories=[row.category], sources=[row.source_name],
            )  # fmt: skip
        else:
            ref.ids.append(str(row.id))
            ref.confidence = max(ref.confidence, row.confidence)
            if row.status == "confirmed":
                ref.status = "confirmed"
            if row.category not in ref.categories:
                ref.categories.append(row.category)
            if row.source_name not in ref.sources:
                ref.sources.append(row.source_name)
    return index


def record_hits(db: Session, ids: list[str], count: int, when: datetime) -> None:
    db.execute(
        update(ThreatIndicator)
        .where(ThreatIndicator.id.in_([uuid.UUID(i) for i in ids]))
        .values(hit_count=ThreatIndicator.hit_count + count, last_hit_at=when)
    )


def lookup(db: Session, principal: Principal, value: str) -> list[ThreatIndicator]:
    """Indicators (any state) for one value, e.g. from the alert or event view."""
    found = classify(value)
    if found is None:
        return []
    return list(
        db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == principal.organization_id,
                ThreatIndicator.type == found[0],
                ThreatIndicator.value == found[1],
            )
        ).all()
    )
