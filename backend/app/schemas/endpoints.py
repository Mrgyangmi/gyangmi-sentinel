import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.services.ingest.agent import LOG_TYPES


class AgentInventory(BaseModel):
    model_config = ConfigDict(extra="ignore")
    os_family: str | None = Field(default=None, max_length=32)
    os_name: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    kernel_version: str | None = Field(default=None, max_length=128)
    architecture: str | None = Field(default=None, max_length=32)
    agent_version: str | None = Field(default=None, max_length=32)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    boot_time: datetime | None = None


class AgentMetrics(BaseModel):
    model_config = ConfigDict(extra="ignore")
    cpu_percent: float | None = Field(default=None, ge=0, le=100 * 1024)
    memory_total_bytes: int | None = Field(default=None, ge=0)
    memory_used_bytes: int | None = Field(default=None, ge=0)
    disk_total_bytes: int | None = Field(default=None, ge=0)
    disk_used_bytes: int | None = Field(default=None, ge=0)
    uptime_seconds: int | None = Field(default=None, ge=0)
    process_count: int | None = Field(default=None, ge=0)
    load_1m: float | None = Field(default=None, ge=0)


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=100)
    hostname: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._-]+$")
    inventory: AgentInventory = Field(default_factory=AgentInventory)


class AgentPolicyOut(BaseModel):
    version: int
    heartbeat_seconds: int
    log_files: list[dict[str, str]]
    fim_paths: list[str]
    fim_interval_seconds: int
    process_interval_seconds: int


class EnrollResponse(BaseModel):
    endpoint_id: uuid.UUID
    agent_key: str = Field(description="Shown once. The agent stores it with 0600 permissions.")
    policy: AgentPolicyOut


class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    inventory: AgentInventory = Field(default_factory=AgentInventory)
    metrics: AgentMetrics = Field(default_factory=AgentMetrics)
    dropped_events: int = Field(default=0, ge=0)


class HeartbeatResponse(BaseModel):
    server_time: datetime
    policy: AgentPolicyOut


class AgentEvents(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[dict[str, Any]] = Field(min_length=1)


class TokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    expires_in_hours: int = Field(default=24, ge=1, le=720)
    max_uses: int = Field(default=1, ge=1, le=1000)


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    token_prefix: str
    expires_at: datetime
    max_uses: int
    uses: int
    revoked_at: datetime | None
    created_at: datetime
    state: Literal["active", "used", "expired", "revoked"]


class TokenCreated(TokenOut):
    token: str = Field(description="Shown once.")


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    hostname: str
    display_name: str | None
    os_family: str
    os_name: str | None
    os_version: str | None
    kernel_version: str | None
    architecture: str | None
    agent_version: str | None
    ip_addresses: list[str]
    last_remote_ip: str | None
    boot_time: datetime | None
    metrics: dict[str, Any]
    tags: list[str]
    state: Literal["online", "offline", "revoked"]
    enrolled_at: datetime
    last_seen_at: datetime | None
    went_offline_at: datetime | None
    revoked_at: datetime | None
    key_prefix: str
    log_source_id: uuid.UUID
    dropped_events: int


class EndpointUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(default=None, max_length=255)
    tags: list[str] | None = Field(default=None, max_length=20)

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        cleaned = sorted({t.strip().lower() for t in value if t.strip()})
        if any(len(t) > 40 for t in cleaned):
            raise ValueError("tags are at most 40 characters")
        return cleaned


class EndpointRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=500)


class EndpointSummary(BaseModel):
    total: int
    online: int
    offline: int
    revoked: int


class LogFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=2, max_length=1024, pattern=r"^/")
    log_type: str

    @field_validator("log_type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in LOG_TYPES:
            raise ValueError(f"log_type must be one of {', '.join(LOG_TYPES)}")
        return value


class PolicyOut(AgentPolicyOut):
    offline_after_seconds: int
    updated_at: datetime


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    heartbeat_seconds: int | None = Field(default=None, ge=10, le=3600)
    offline_after_seconds: int | None = Field(default=None, ge=60, le=86400)
    log_files: list[LogFile] | None = Field(default=None, max_length=50)
    fim_paths: list[str] | None = Field(default=None, max_length=200)
    fim_interval_seconds: int | None = Field(default=None, ge=30, le=86400)
    process_interval_seconds: int | None = Field(default=None, ge=0, le=86400)

    @field_validator("fim_paths")
    @classmethod
    def _paths(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        cleaned = list(dict.fromkeys(p.strip() for p in value if p.strip()))
        for p in cleaned:
            if not p.startswith("/") or len(p) > 1024 or ".." in p.split("/"):
                raise ValueError("FIM paths must be absolute paths without '..'")
        return cleaned
