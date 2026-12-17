"""Administrative commands.

Usage:
    python -m app.cli bootstrap --org-name "Lab" --org-slug lab --email admin@example.com \
        --name "Admin" [--password ...]
    python -m app.cli sync-roles
    python -m app.cli seed-rules
    python -m app.cli ship [--source-key KEY] [--synthetic] FILE...
        (key from --source-key, else $SENTINEL_SOURCE_KEY, else a hidden prompt)
    python -m app.cli attack-import [--version 20.1 | --file enterprise-attack.json]
        (MITRE ATT&CK Enterprise from MITRE's official attack-stix-data repository)
"""

import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from sqlalchemy import select

from app.core.errors import AppError
from app.db.session import SessionLocal
from app.models import Organization
from app.services import bootstrap
from app.services.detection.rules import seed_default_rules


def cmd_bootstrap(args: argparse.Namespace) -> int:
    password = args.password or getpass.getpass("Admin password: ")
    with SessionLocal() as db:
        try:
            org = db.scalar(select(Organization).where(Organization.slug == args.org_slug))
            if org is None:
                org = bootstrap.create_organization(db, args.org_name, args.org_slug)
            user = bootstrap.create_admin(db, org, args.email, args.name, password)
            db.commit()
        except AppError as exc:
            db.rollback()
            print(f"error: {exc.message}", file=sys.stderr)
            return 1
    with SessionLocal() as db:
        added = seed_default_rules(db, org.id)
    print(f"Created admin {user.email} in organization '{org.slug}'.")
    if added:
        print(f"Added {added} built-in detection rules.")
    return 0


def cmd_seed_rules(_: argparse.Namespace) -> int:
    with SessionLocal() as db:
        for org in db.scalars(select(Organization)).all():
            added = seed_default_rules(db, org.id)
            print(f"{org.slug}: added {added} built-in detection rule(s)")
    return 0


def cmd_sync_roles(_: argparse.Namespace) -> int:
    with SessionLocal() as db:
        orgs = db.scalars(select(Organization)).all()
        for org in orgs:
            bootstrap.sync_builtin_roles(db, org)
        db.commit()
    print(f"Synchronized permissions and built-in roles for {len(orgs)} organization(s).")
    return 0


def cmd_attack_import(args: argparse.Namespace) -> int:
    from app.services import attack

    try:
        if args.file == "-":
            data, source = sys.stdin.buffer.read(), "file:stdin"
        elif args.file:
            path = Path(args.file)
            data, source = path.read_bytes(), f"file:{path.name}"
        else:
            print("Downloading MITRE ATT&CK Enterprise from MITRE's attack-stix-data repository…")
            data, source = attack.download(args.version)
        with SessionLocal() as db:
            version, changed = attack.import_framework(db, data, source)
    except (attack.AttackImportError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if changed:
        print(f"Loaded ATT&CK Enterprise v{version.version}: {version.tactic_count} tactics, "
              f"{version.technique_count} techniques and sub-techniques (sha256 "
              f"{version.stix_sha256[:16]}…).")  # fmt: skip
    else:
        print(f"ATT&CK Enterprise v{version.version} is already loaded (same file).")
    return 0


def _read_events(path: Path, synthetic: bool) -> list[dict]:
    events: list[dict] = []
    is_json_lines = path.suffix in {".ndjson", ".jsonl"}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        event = json.loads(line) if is_json_lines else {"message": line}
        if synthetic:
            event.setdefault("labels", {})["synthetic"] = "true"
        events.append(event)
    return events


_KEY_PATTERN = re.compile(r"^gsk_[A-Za-z0-9_-]{20,}$")


def resolve_source_key(cli_value: str | None) -> str:
    """Source key from the option, the SENTINEL_SOURCE_KEY variable, or a hidden prompt.

    The key is never echoed. Placeholders such as ``gsk_...`` are rejected with a hint.
    """
    key = (cli_value or os.environ.get("SENTINEL_SOURCE_KEY") or "").strip()
    if not key:
        if not sys.stdin.isatty():
            raise ValueError("no source key: use --source-key or set SENTINEL_SOURCE_KEY")
        key = getpass.getpass("Source key (input hidden): ").strip()
    if not _KEY_PATTERN.match(key):
        raise ValueError(
            "that does not look like a source key. Copy the full key (starts with gsk_) "
            "shown once when the source was created, or use Rotate key to get a new one."
        )
    return key


def cmd_ship(args: argparse.Namespace) -> int:
    """Send a log file to the ingest API (lab and demo use)."""
    try:
        args.source_key = resolve_source_key(args.source_key)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if urllib.parse.urlsplit(args.url).scheme not in ("http", "https"):
        print("error: --url must start with http:// or https://", file=sys.stderr)
        return 2
    total = {"accepted": 0, "duplicates": 0, "failed": 0}
    for file in args.files:
        events = _read_events(Path(file), args.synthetic)
        for start in range(0, len(events), args.batch_size):
            chunk = events[start : start + args.batch_size]
            request = urllib.request.Request(  # noqa: S310 - URL is operator supplied
                args.url,
                data=json.dumps({"events": chunk}).encode(),
                headers={"Content-Type": "application/json",
                         "X-Sentinel-Source-Key": args.source_key},
                method="POST",
            )  # fmt: skip
            try:
                with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - scheme checked above  # nosec B310
                    result = json.load(response)
            except urllib.error.HTTPError as exc:
                hint = " (wrong, rotated or disabled source key)" if exc.code == 401 else ""
                print(f"error: {exc.code}{hint} {exc.read().decode()[:300]}", file=sys.stderr)
                return 1
            for key in total:
                total[key] += result[key]
            for failure in result["failures"]:
                print(f"  {file}: event {start + failure['position']}: "
                      f"{failure['reason']} ({failure['detail']})")  # fmt: skip
    print(f"accepted={total['accepted']} duplicates={total['duplicates']} failed={total['failed']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("bootstrap", help="Create an organization (if needed) and an admin user")
    b.add_argument("--org-name", required=True)
    b.add_argument("--org-slug", required=True)
    b.add_argument("--email", required=True)
    b.add_argument("--name", required=True)
    b.add_argument("--password", help="Omit to be prompted (recommended)")
    b.set_defaults(func=cmd_bootstrap)

    s = sub.add_parser("sync-roles", help="Re-apply the permission catalogue to built-in roles")
    s.set_defaults(func=cmd_sync_roles)

    sr = sub.add_parser(
        "seed-rules", help="Add missing built-in detection rules to every organization"
    )
    sr.set_defaults(func=cmd_seed_rules)

    sh = sub.add_parser("ship", help="Send log files to the ingest API")
    sh.add_argument("files", nargs="+", help="Log files (.log = one line per event, .ndjson)")
    sh.add_argument("--source-key", help="Omit to use $SENTINEL_SOURCE_KEY or a hidden prompt")
    sh.add_argument("--url", default="http://localhost:8000/api/v1/events/ingest")
    sh.add_argument("--batch-size", type=int, default=500)
    sh.add_argument("--synthetic", action="store_true", help="Label events as synthetic")
    sh.set_defaults(func=cmd_ship)

    at = sub.add_parser("attack-import", help="Load MITRE ATT&CK Enterprise (official STIX data)")
    group = at.add_mutually_exclusive_group()
    group.add_argument("--version", help="ATT&CK version such as 20.1 (default: latest)")
    group.add_argument(
        "--file", help="A downloaded enterprise-attack.json, or - to read it from standard input"
    )
    at.set_defaults(func=cmd_attack_import)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
