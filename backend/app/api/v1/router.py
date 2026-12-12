from fastapi import APIRouter

from app.api.v1.endpoints import alerts, audit, auth, dashboard, events, logs, rules, users

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(audit.router)
api_router.include_router(logs.router)
api_router.include_router(events.router)
api_router.include_router(rules.router)
api_router.include_router(alerts.router)
api_router.include_router(alerts.suppressions)
api_router.include_router(alerts.notifications)
api_router.include_router(dashboard.router)
