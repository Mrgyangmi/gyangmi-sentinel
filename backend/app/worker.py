"""Background worker: runs the detection engine on a schedule, marks silent endpoints
offline, refreshes threat intelligence feeds, starts alert-triggered response playbooks and
generates scheduled reports.

    python -m app.worker            # run forever
    python -m app.worker --once     # one cycle (useful for tests and cron)

Only one worker is active at a time: it holds a PostgreSQL advisory lock. Extra workers wait
as hot standbys and take over if the active one stops.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import SessionLocal, engine
from app.services import intel, reports, response
from app.services.detection.runner import ensure_defaults_seeded, prune_executions, run_cycle
from app.services.endpoints import mark_offline

logger = logging.getLogger("sentinel.worker")
LOCK_KEY = 0x5E17_1E1  # arbitrary constant shared by all workers
_stop = False


def _handle_stop(signum: int, _frame: object) -> None:
    global _stop
    _stop = True
    logger.info("stopping after the current cycle (signal %s)", signum)


def run_once() -> None:
    with SessionLocal() as db:
        added = ensure_defaults_seeded(db)
        if added:
            logger.info("seeded %s built-in detection rules", added)
        try:
            offline = mark_offline(db)
            if offline:
                logger.info("%s endpoint(s) stopped reporting", offline)
        except Exception:  # noqa: BLE001 - never stop detection because of this check
            db.rollback()
            logger.exception("offline check failed")
        try:
            refreshed = intel.refresh_due_feeds(db)
            if refreshed:
                logger.info("refreshed %s threat intelligence feed(s)", refreshed)
        except Exception:  # noqa: BLE001 - a broken feed must not stop detection
            db.rollback()
            logger.exception("threat feed refresh failed")
        report = run_cycle(db)
        try:
            started = response.run_automatic(db)
            if started:
                logger.info("started %s automatic response playbook run(s)", started)
        except Exception:  # noqa: BLE001 - a playbook problem must not stop detection
            db.rollback()
            logger.exception("automatic response failed")
        try:
            generated = reports.run_due_schedules(db)
            if generated:
                logger.info("generated %s scheduled report(s)", generated)
        except Exception:  # noqa: BLE001
            db.rollback()
            logger.exception("scheduled reports failed")
    logger.info(
        "detection cycle: rules=%s failed=%s alerts_created=%s merged=%s mails=%s",
        report.rules_run,
        report.rules_failed,
        report.alerts_created,
        report.alerts_merged,
        report.escalated_mails,
    )


def run_forever() -> None:
    interval = get_settings().detection_interval_seconds
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    with engine.connect() as lock_conn:
        while not _stop:
            got = lock_conn.execute(
                text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}
            ).scalar()
            lock_conn.commit()
            if got:
                break
            logger.info("another worker is active; waiting")
            time.sleep(interval)
        logger.info("detection worker active, interval %ss", interval)
        last_prune = datetime.min.replace(tzinfo=UTC)
        while not _stop:
            started = time.monotonic()
            try:
                run_once()
                if datetime.now(UTC) - last_prune > timedelta(hours=1):
                    with SessionLocal() as db:
                        prune_executions(db)
                    last_prune = datetime.now(UTC)
            except Exception:
                logger.exception("detection cycle failed")
            elapsed = time.monotonic() - started
            for _ in range(int(max(1, interval - elapsed))):
                if _stop:
                    break
                time.sleep(1)


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    get_settings().assert_production_safe()
    parser = argparse.ArgumentParser(prog="python -m app.worker")
    parser.add_argument("--once", action="store_true", help="Run one detection cycle and exit")
    args = parser.parse_args(argv)
    if args.once:
        run_once()
    else:
        run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
