from fastapi import APIRouter

from app.api.v1.endpoints import (
    alerts,
    attack,
    audit,
    auth,
    dashboard,
    endpoints,
    events,
    incidents,
    intel,
    logs,
    network,
    reports,
    response,
    rules,
    users,
)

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
api_router.include_router(endpoints.agents)
api_router.include_router(endpoints.router)
api_router.include_router(network.router)
api_router.include_router(incidents.router)
api_router.include_router(intel.router)
api_router.include_router(attack.router)
api_router.include_router(response.router)
api_router.include_router(reports.router)
