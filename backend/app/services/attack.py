"""MITRE ATT&CK: import the framework from MITRE's official STIX 2.1 data, map rules and
incidents to techniques, and compute detection coverage and gaps.

Coverage means "an enabled rule is designed to detect this technique". It says nothing about
how well the rule works on your data, and a mapped alert is not proof that the technique was
used: analysts decide that in an incident.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from app.core.errors import bad_request, conflict, not_found
from app.models import (
    AttackTactic,
    AttackTechnique,
    AttackVersion,
    DetectionRule,
    IncidentTechnique,
    RuleTechnique,
    User,
)
from app.services import audit
from app.services.principal import Principal

DOMAIN = "enterprise-attack"
OFFICIAL_INDEX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
OFFICIAL_HOST = "raw.githubusercontent.com"
OFFICIAL_PREFIX = "/mitre-attack/attack-stix-data/"
MAX_BUNDLE_BYTES = 200 * 1024 * 1024
ALERT_WINDOW = timedelta(days=30)


class AttackImportError(Exception):
    pass


# ------------------------------------------------------------------ STIX parsing


@dataclass
class ParsedTactic:
    external_id: str
    shortname: str
    name: str
    description: str
    url: str
    position: int


@dataclass
class ParsedTechnique:
    external_id: str
    name: str
    description: str
    url: str
    tactics: list[str]
    platforms: list[str]
    is_subtechnique: bool
    revoked: bool
    deprecated: bool
    modified: datetime | None
    revoked_by: str | None = None


@dataclass
class ParsedFramework:
    version: str
    released_at: datetime | None
    tactics: list[ParsedTactic] = field(default_factory=list)
    techniques: list[ParsedTechnique] = field(default_factory=list)


def _mitre_ref(obj: dict[str, Any]) -> dict[str, Any] | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref
    return None


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_bundle(data: bytes) -> ParsedFramework:
    """Parse an Enterprise ATT&CK STIX 2.1 bundle (as published by MITRE)."""
    try:
        bundle = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AttackImportError("the file is not valid JSON") from exc
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise AttackImportError("the file is not a STIX bundle")
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict)]
    by_id = {o.get("id"): o for o in objects}

    collections = [o for o in objects if o.get("type") == "x-mitre-collection"]
    matrices = [o for o in objects if o.get("type") == "x-mitre-matrix"]
    if not matrices:
        raise AttackImportError("no ATT&CK matrix found in the bundle")
    matrix = matrices[0]
    domains = set(matrix.get("x_mitre_domains") or [DOMAIN])
    if DOMAIN not in domains:
        raise AttackImportError(f"this is not Enterprise ATT&CK (domains: {sorted(domains)})")
    version = (collections[0].get("x_mitre_version") if collections else None) or ""
    if not version:
        raise AttackImportError("the bundle does not state its ATT&CK version")
    released = _ts(collections[0].get("modified")) if collections else _ts(matrix.get("modified"))

    framework = ParsedFramework(version=str(version)[:16], released_at=released)
    for position, ref in enumerate(matrix.get("tactic_refs") or []):
        tactic = by_id.get(ref)
        mitre = _mitre_ref(tactic) if tactic else None
        if not tactic or not mitre:
            continue
        framework.tactics.append(
            ParsedTactic(
                external_id=mitre["external_id"],
                shortname=str(tactic.get("x_mitre_shortname") or ""),
                name=str(tactic.get("name") or ""),
                description=str(tactic.get("description") or ""),
                url=str(mitre.get("url") or ""),
                position=position,
            )
        )
    if not framework.tactics:
        raise AttackImportError("the matrix lists no tactics")

    external: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        mitre = _mitre_ref(obj)
        if mitre is None:
            continue
        external[obj["id"]] = mitre["external_id"]
        framework.techniques.append(
            ParsedTechnique(
                external_id=mitre["external_id"],
                name=str(obj.get("name") or ""),
                description=str(obj.get("description") or ""),
                url=str(mitre.get("url") or ""),
                tactics=[
                    p["phase_name"]
                    for p in obj.get("kill_chain_phases") or []
                    if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
                ],
                platforms=[str(p) for p in obj.get("x_mitre_platforms") or []],
                is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
                revoked=bool(obj.get("revoked")),
                deprecated=bool(obj.get("x_mitre_deprecated")),
                modified=_ts(obj.get("modified")),
            )
        )
    if not framework.techniques:
        raise AttackImportError("the bundle contains no techniques")
    replaced = {}
    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "revoked-by":
            src, dst = external.get(obj.get("source_ref")), external.get(obj.get("target_ref"))
            if src and dst:
                replaced[src] = dst
    for t in framework.techniques:
        t.revoked_by = replaced.get(t.external_id)
    return framework


# ------------------------------------------------------------------ import


def official_url(version: str | None) -> str:
    """URL of the Enterprise ATT&CK bundle in MITRE's attack-stix-data repository. Without a
    version, the latest release listed in MITRE's index is used."""
    if version:
        if not all(c.isdigit() or c == "." for c in version):
            raise AttackImportError("the version looks like 20.1")
        return (
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            f"enterprise-attack/enterprise-attack-{version}.json"
        )
    index = json.loads(_fetch(OFFICIAL_INDEX, 5 * 1024 * 1024))
    for collection in index.get("collections", []):
        if collection.get("name") == "Enterprise ATT&CK" and collection.get("versions"):
            url = str(collection["versions"][0]["url"])
            _check_official(url)
            return url
    raise AttackImportError("Enterprise ATT&CK was not found in MITRE's index")


def _check_official(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != OFFICIAL_HOST
        or not parsed.path.startswith(OFFICIAL_PREFIX)
    ):
        raise AttackImportError("only MITRE's official attack-stix-data repository is used")


def _fetch(url: str, limit: int) -> bytes:
    _check_official(url)
    request = urllib.request.Request(url, headers={"User-Agent": "GyangmiSentinel-attack/1"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=120) as resp:  # noqa: S310 - https, fixed host
            data = resp.read(limit + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AttackImportError(f"download failed: {exc}") from exc
    if len(data) > limit:
        raise AttackImportError("the download is larger than expected")
    return data


def download(version: str | None) -> tuple[bytes, str]:
    url = official_url(version)
    return _fetch(url, MAX_BUNDLE_BYTES), url


def import_framework(db: Session, data: bytes, source: str) -> tuple[AttackVersion, bool]:
    """Store a parsed framework as the current version. Returns (version, changed)."""
    digest = hashlib.sha256(data).hexdigest()
    current = current_version(db)
    if current is not None and current.stix_sha256 == digest:
        return current, False
    framework = parse_bundle(data)
    existing = db.scalar(
        select(AttackVersion).where(
            AttackVersion.domain == DOMAIN, AttackVersion.version == framework.version
        )
    )
    if existing is not None:
        db.execute(delete(AttackTactic).where(AttackTactic.version_id == existing.id))
        db.execute(delete(AttackTechnique).where(AttackTechnique.version_id == existing.id))
        version = existing
    else:
        version = AttackVersion(domain=DOMAIN, version=framework.version)
        db.add(version)
    version.source, version.stix_sha256 = source[:500], digest
    version.released_at = framework.released_at
    version.tactic_count = len(framework.tactics)
    version.technique_count = sum(
        1 for t in framework.techniques if not t.revoked and not t.deprecated
    )
    db.flush()
    # Older releases keep their history row only.
    old = select(AttackVersion.id).where(AttackVersion.id != version.id)
    db.execute(delete(AttackTactic).where(AttackTactic.version_id.in_(old)))
    db.execute(delete(AttackTechnique).where(AttackTechnique.version_id.in_(old)))
    db.execute(update(AttackVersion).values(is_current=False))
    version.is_current = True
    db.add_all(
        AttackTactic(version_id=version.id, external_id=t.external_id, shortname=t.shortname,
                     name=t.name, description=t.description, url=t.url, position=t.position)
        for t in framework.tactics
    )  # fmt: skip
    db.add_all(
        AttackTechnique(
            version_id=version.id, external_id=t.external_id, name=t.name[:200],
            description=t.description, url=t.url[:300],
            parent_id=t.external_id.split(".")[0] if t.is_subtechnique else None,
            is_subtechnique=t.is_subtechnique, tactics=t.tactics, platforms=t.platforms,
            revoked=t.revoked, revoked_by=t.revoked_by, deprecated=t.deprecated,
            modified=t.modified,
        )
        for t in framework.techniques
    )  # fmt: skip
    # The framework is shared reference data (not per organization): the version row records
    # what was imported, from where, with which hash and when.
    db.commit()
    return version, True


# ------------------------------------------------------------------ reading


def current_version(db: Session) -> AttackVersion | None:
    return db.scalar(
        select(AttackVersion).where(AttackVersion.domain == DOMAIN, AttackVersion.is_current)
    )


def require_version(db: Session) -> AttackVersion:
    version = current_version(db)
    if version is None:
        raise bad_request(
            "MITRE ATT&CK is not loaded yet. An administrator loads it with: "
            "python -m app.cli attack-import",
            "attack_not_loaded",
        )
    return version


def tactics(db: Session, version: AttackVersion) -> list[AttackTactic]:
    return list(
        db.scalars(
            select(AttackTactic)
            .where(AttackTactic.version_id == version.id)
            .order_by(AttackTactic.position)
        ).all()
    )


def _active(version: AttackVersion):  # type: ignore[no-untyped-def]
    return select(AttackTechnique).where(
        AttackTechnique.version_id == version.id,
        AttackTechnique.revoked.is_(False),
        AttackTechnique.deprecated.is_(False),
    )


def list_techniques(
    db: Session,
    version: AttackVersion,
    *,
    q: str | None,
    tactic: str | None,
    platform: str | None,
    subtechniques: bool,
    offset: int,
    limit: int,
) -> tuple[list[AttackTechnique], int]:
    stmt = _active(version)
    if not subtechniques:
        stmt = stmt.where(AttackTechnique.is_subtechnique.is_(False))
    if tactic:
        stmt = stmt.where(AttackTechnique.tactics.contains([tactic]))
    if platform:
        stmt = stmt.where(AttackTechnique.platforms.contains([platform]))
    if q:
        term = q.strip()
        if term.upper().startswith("T") and term[1:2].isdigit():
            stmt = stmt.where(AttackTechnique.external_id.startswith(term.upper()))
        else:
            clean = term.replace("%", "").replace("_", "")
            stmt = stmt.where(AttackTechnique.name.ilike(f"%{clean}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(AttackTechnique.external_id).offset(offset).limit(limit))
    return list(items.all()), total


def get_technique(db: Session, version: AttackVersion, external_id: str) -> AttackTechnique:
    technique = db.scalar(
        select(AttackTechnique).where(
            AttackTechnique.version_id == version.id,
            AttackTechnique.external_id == external_id.upper(),
        )
    )
    if technique is None:
        raise not_found("Technique not found")
    return technique


def platforms(db: Session, version: AttackVersion) -> list[str]:
    rows = db.execute(
        select(func.jsonb_array_elements_text(AttackTechnique.platforms).label("p"))
        .where(AttackTechnique.version_id == version.id)
        .distinct()
    ).all()
    return sorted(r.p for r in rows)


def validate_ids(db: Session, ids: list[str]) -> list[str]:
    """Normalize technique IDs and check that each is a current, active technique."""
    version = require_version(db)
    wanted = sorted({i.strip().upper() for i in ids if i.strip()})
    found = {
        t.external_id: t
        for t in db.scalars(
            select(AttackTechnique).where(
                AttackTechnique.version_id == version.id, AttackTechnique.external_id.in_(wanted)
            )
        ).all()
    }
    for tid in wanted:
        t = found.get(tid)
        if t is None:
            raise bad_request(f"{tid} is not an ATT&CK technique in v{version.version}",
                              "unknown_technique")  # fmt: skip
        if t.revoked:
            hint = f"; use {t.revoked_by}" if t.revoked_by else ""
            raise bad_request(f"{tid} was revoked by MITRE{hint}", "revoked_technique")
        if t.deprecated:
            raise bad_request(f"{tid} is deprecated by MITRE", "deprecated_technique")
    return wanted


def names(db: Session, ids: set[str]) -> dict[str, dict[str, Any]]:
    """Name and status of technique IDs in the current version (unknown IDs are left out)."""
    version = current_version(db)
    if version is None or not ids:
        return {}
    rows = db.scalars(
        select(AttackTechnique).where(
            AttackTechnique.version_id == version.id, AttackTechnique.external_id.in_(ids)
        )
    ).all()
    return {
        t.external_id: {"name": t.name, "url": t.url, "revoked": t.revoked,
                        "revoked_by": t.revoked_by, "deprecated": t.deprecated}
        for t in rows
    }  # fmt: skip


# ------------------------------------------------------------------ rule mappings


def rule_techniques(db: Session, rule_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    out: dict[uuid.UUID, list[str]] = {r: [] for r in rule_ids}
    if not rule_ids:
        return out
    rows = db.execute(
        select(RuleTechnique.rule_id, RuleTechnique.technique_id)
        .where(RuleTechnique.rule_id.in_(rule_ids))
        .order_by(RuleTechnique.technique_id)
    ).all()
    for rule_id, tid in rows:
        out[rule_id].append(tid)
    return out


def set_rule_techniques(
    db: Session, principal: Principal, rule_id: uuid.UUID, ids: list[str]
) -> list[str]:
    rule = db.get(DetectionRule, rule_id)
    if rule is None or rule.organization_id != principal.organization_id:
        raise not_found("Rule not found")
    wanted = validate_ids(db, ids)
    before = rule_techniques(db, [rule.id])[rule.id]
    db.execute(
        delete(RuleTechnique).where(
            RuleTechnique.rule_id == rule.id, RuleTechnique.technique_id.not_in(wanted)
        )
    )
    for tid in set(wanted) - set(before):
        db.add(
            RuleTechnique(
                organization_id=rule.organization_id, rule_id=rule.id, technique_id=tid,
                source="analyst", mapped_by=principal.user_id,
            )
        )  # fmt: skip
    audit.record(
        db, organization_id=principal.organization_id, actor_user_id=principal.user_id,
        action="attack.rule_mapping", target_type="detection_rule", target_id=rule.id,
        details={"before": before, "after": wanted}, ip_address=principal.ip_address,
    )  # fmt: skip
    db.commit()
    return wanted


# ------------------------------------------------------------------ incident mappings


def incident_techniques(db: Session, incident_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = db.execute(
        select(IncidentTechnique, User.full_name)
        .outerjoin(User, User.id == IncidentTechnique.mapped_by)
        .where(IncidentTechnique.incident_id == incident_id)
        .order_by(IncidentTechnique.technique_id)
    ).all()
    info = names(db, {r[0].technique_id for r in rows})
    return [
        {"technique_id": it.technique_id, "name": info.get(it.technique_id, {}).get("name"),
         "url": info.get(it.technique_id, {}).get("url"), "confidence": it.confidence,
         "note": it.note, "mapped_by_name": who, "created_at": it.created_at}
        for it, who in rows
    ]  # fmt: skip


# ------------------------------------------------------------------ coverage and gaps


def _enabled_rule_counts(db: Session, org_id: uuid.UUID) -> tuple[dict[str, int], dict[str, int]]:
    rows = db.execute(
        select(RuleTechnique.technique_id, DetectionRule.is_enabled, func.count())
        .join(DetectionRule, DetectionRule.id == RuleTechnique.rule_id)
        .where(RuleTechnique.organization_id == org_id)
        .group_by(RuleTechnique.technique_id, DetectionRule.is_enabled)
    ).all()
    enabled: dict[str, int] = {}
    total: dict[str, int] = {}
    for tid, is_enabled, count in rows:
        total[tid] = total.get(tid, 0) + count
        if is_enabled:
            enabled[tid] = enabled.get(tid, 0) + count
    return enabled, total


def alert_counts(db: Session, org_id: uuid.UUID, since: datetime) -> dict[str, int]:
    rows = db.execute(
        text(
            "SELECT t.tid, count(*) FROM alerts a "
            "CROSS JOIN LATERAL jsonb_array_elements_text(a.attack_techniques) AS t(tid) "
            "WHERE a.organization_id = :org AND a.created_at >= :since GROUP BY t.tid"
        ),
        {"org": org_id, "since": since},
    ).all()
    return {tid: count for tid, count in rows}


def coverage(db: Session, principal: Principal, platform: str | None) -> dict[str, Any]:
    version = require_version(db)
    enabled, total = _enabled_rule_counts(db, principal.organization_id)
    alerts = alert_counts(db, principal.organization_id, datetime.now(UTC) - ALERT_WINDOW)
    stmt = _active(version)
    if platform:
        stmt = stmt.where(AttackTechnique.platforms.contains([platform]))
    techniques = list(db.scalars(stmt.order_by(AttackTechnique.external_id)).all())
    subs: dict[str, list[AttackTechnique]] = {}
    for t in techniques:
        if t.is_subtechnique and t.parent_id:
            subs.setdefault(t.parent_id, []).append(t)

    def cell(t: AttackTechnique) -> dict[str, Any]:
        children = subs.get(t.external_id, [])
        covered_subs = [s.external_id for s in children if enabled.get(s.external_id)]
        direct = enabled.get(t.external_id, 0)
        state = "covered" if direct else ("partial" if covered_subs else "none")
        return {
            "id": t.external_id, "name": t.name, "state": state,
            "rules_enabled": direct + sum(enabled.get(s, 0) for s in covered_subs),
            "rules_total": total.get(t.external_id, 0)
            + sum(total.get(s.external_id, 0) for s in children),
            "alerts_30d": alerts.get(t.external_id, 0)
            + sum(alerts.get(s.external_id, 0) for s in children),
            "subtechniques": len(children), "subtechniques_covered": covered_subs,
        }  # fmt: skip

    columns = []
    counted: set[str] = set()
    covered: set[str] = set()
    for tactic in tactics(db, version):
        cells = [
            cell(t) for t in techniques if not t.is_subtechnique and tactic.shortname in t.tactics
        ]
        for c in cells:
            counted.add(c["id"])
            if c["state"] != "none":
                covered.add(c["id"])
        columns.append({
            "id": tactic.external_id, "shortname": tactic.shortname, "name": tactic.name,
            "techniques": sorted(cells, key=lambda c: (c["state"] == "none", c["name"])),
            "covered": sum(1 for c in cells if c["state"] != "none"), "total": len(cells),
        })  # fmt: skip
    return {
        "version": version.version,
        "platform": platform,
        "tactics": columns,
        "techniques_total": len(counted),
        "techniques_covered": len(covered),
        "note": "Covered means an enabled rule is designed to detect the technique. It does "
        "not measure how well the rule works on your data.",
    }


def gaps(
    db: Session, principal: Principal, platform: str | None, tactic: str | None
) -> list[dict[str, Any]]:
    data = coverage(db, principal, platform)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for column in data["tactics"]:
        if tactic and column["shortname"] != tactic:
            continue
        for c in column["techniques"]:
            if c["state"] == "none" and c["id"] not in seen:
                seen.add(c["id"])
                out.append({"id": c["id"], "name": c["name"], "tactic": column["name"],
                            "subtechniques": c["subtechniques"],
                            "rules_disabled": c["rules_total"]})  # fmt: skip
    return out


def navigator_layer(db: Session, principal: Principal, platform: str | None) -> dict[str, Any]:
    """Coverage as an ATT&CK Navigator layer (format 4.5)."""
    version = require_version(db)
    enabled, _ = _enabled_rule_counts(db, principal.organization_id)
    major = version.version.split(".")[0]
    rules = db.execute(
        select(RuleTechnique.technique_id, DetectionRule.name)
        .join(DetectionRule, DetectionRule.id == RuleTechnique.rule_id)
        .where(RuleTechnique.organization_id == principal.organization_id,
               DetectionRule.is_enabled.is_(True))
    ).all()  # fmt: skip
    by_tid: dict[str, list[str]] = {}
    for tid, name in rules:
        by_tid.setdefault(tid, []).append(name)
    return {
        "name": "Gyangmi Sentinel detection coverage",
        "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
        "domain": DOMAIN,
        "description": "Techniques that enabled detection rules are designed to detect "
        f"(ATT&CK v{version.version}). Generated {datetime.now(UTC).date().isoformat()}.",
        "filters": {"platforms": [platform]} if platform else {},
        "techniques": [
            {
                "techniqueID": tid,
                "score": count,
                "enabled": True,
                "comment": "Rules: " + "; ".join(sorted(by_tid.get(tid, []))),
            }
            for tid, count in sorted(enabled.items())
        ],  # fmt: skip
        "gradient": {"colors": ["#c6dbef", "#08519c"], "minValue": 0, "maxValue": 5},
        "legendItems": [],
        "showTacticRowBackground": False,
        "selectSubtechniquesWithParent": False,
    }


def dashboard(db: Session, principal: Principal) -> dict[str, Any] | None:
    version = current_version(db)
    if version is None:
        return {"loaded": False, "version": None, "techniques_covered": 0,
                "techniques_total": 0, "top_alert_techniques": []}  # fmt: skip
    data = coverage(db, principal, None)
    alerts = alert_counts(db, principal.organization_id, datetime.now(UTC) - ALERT_WINDOW)
    info = names(db, set(alerts))
    top = sorted(alerts.items(), key=lambda kv: -kv[1])[:5]
    return {
        "loaded": True,
        "version": version.version,
        "techniques_covered": data["techniques_covered"],
        "techniques_total": data["techniques_total"],
        "top_alert_techniques": [
            {"id": tid, "name": info.get(tid, {}).get("name"), "alerts": n} for tid, n in top
        ],
    }


def history(db: Session) -> list[AttackVersion]:
    return list(db.scalars(select(AttackVersion).order_by(AttackVersion.created_at.desc())).all())


def ensure_unique(db: Session, incident_id: uuid.UUID, tid: str) -> None:
    if db.get(IncidentTechnique, (incident_id, tid)) is not None:
        raise conflict(f"{tid} is already recorded for this incident")
