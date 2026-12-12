import uuid
from datetime import datetime
from typing import Any

from pydantic import EmailStr, Field

from app.schemas.common import ORMModel, StrictModel


class RoleOut(ORMModel):
    id: uuid.UUID
    name: str
    description: str
    is_system: bool
    permissions: list[str]


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    mfa_enabled: bool
    roles: list[str]
    last_login_at: datetime | None
    locked_until: datetime | None
    created_at: datetime


class UserCreate(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=128)
    roles: list[str] = Field(min_length=1, max_length=10)


class UserUpdate(StrictModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    is_active: bool | None = None
    roles: list[str] | None = Field(default=None, min_length=1, max_length=10)


class SessionOut(ORMModel):
    id: uuid.UUID
    ip_address: str | None
    user_agent: str | None
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


class LoginHistoryOut(ORMModel):
    id: uuid.UUID
    user_id: uuid.UUID | None
    email: str
    success: bool
    failure_reason: str | None
    ip_address: str | None
    user_agent: str | None
    created_at: datetime


class AuditLogOut(ORMModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    action: str
    target_type: str
    target_id: str | None
    details: dict[str, Any]
    ip_address: str | None
    created_at: datetime
