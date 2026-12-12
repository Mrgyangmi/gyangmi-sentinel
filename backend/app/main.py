"""Gyangmi Sentinel API entry point."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.v1.endpoints import health
from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.core.middleware import BodySizeLimitMiddleware, RequestContextMiddleware


def create_app() -> FastAPI:
    settings = get_settings()
    settings.assert_production_safe()
    configure_logging()

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Open-source, modular SIEM and security monitoring platform API.",
        docs_url=None if settings.environment == "production" else "/docs",
        redoc_url=None if settings.environment == "production" else "/redoc",
    )
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )
    # Outermost: refuse oversized bodies before anything reads them (ingest limit + headroom).
    # Largest accepted body: an ingest batch, or base64 evidence (4/3 of the file size).
    max_body = max(settings.ingest_max_body_bytes, settings.evidence_max_bytes * 4 // 3)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=max_body + 65536)
    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(api_router)
    return app


app = create_app()
