"""Administrative commands.

Usage:
    python -m app.cli bootstrap --org-name "Lab" --org-slug lab --email admin@example.com \
        --name "Admin" [--password ...]
    python -m app.cli sync-roles
"""

import argparse
import getpass
import sys

from sqlalchemy import select

from app.core.errors import AppError
from app.db.session import SessionLocal
from app.models import Organization
from app.services import bootstrap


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
    print(f"Created admin {user.email} in organization '{org.slug}'.")
    return 0


def cmd_sync_roles(_: argparse.Namespace) -> int:
    with SessionLocal() as db:
        orgs = db.scalars(select(Organization)).all()
        for org in orgs:
            bootstrap.sync_builtin_roles(db, org)
        db.commit()
    print(f"Synchronized permissions and built-in roles for {len(orgs)} organization(s).")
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

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
