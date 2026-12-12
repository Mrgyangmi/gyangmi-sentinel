from fastapi import APIRouter

from app.api.v1.endpoints import audit, auth, events, logs, users

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(audit.router)
api_router.include_router(logs.router)
api_router.include_router(events.router)
