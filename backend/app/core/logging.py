"""Shared JSON-style log format for the API and the worker."""

import logging

from app.core.config import get_settings


def configure_logging() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=logging.DEBUG if settings.debug else logging.INFO,
        format='{"time":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s",'
        '"message":"%(message)s"}',
    )
    # The Elasticsearch client logs every request at INFO; keep the worker readable.
    logging.getLogger("elastic_transport.transport").setLevel(logging.WARNING)
