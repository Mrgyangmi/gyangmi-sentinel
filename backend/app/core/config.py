"""Application settings loaded from environment variables (12-factor style)."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "Gyangmi Sentinel"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False

    database_url: str = "postgresql+psycopg://sentinel:sentinel_dev@localhost:5432/sentinel"

    # Elasticsearch stores security event documents (Phase 02).
    elasticsearch_url: str = "http://localhost:9200"
    elasticsearch_username: str | None = "elastic"
    elasticsearch_password: SecretStr | None = None
    elasticsearch_index_prefix: str = Field(default="sentinel-events", pattern=r"^[a-z0-9-]+$")
    elasticsearch_timeout_seconds: int = Field(default=10, ge=1, le=120)

    # Redis is optional: when set, rate limits are shared across backend processes.
    redis_url: str | None = None

    # Ingestion limits
    ingest_max_events: int = Field(default=1000, ge=1, le=10000)
    ingest_max_body_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    ingest_max_message_bytes: int = Field(default=32 * 1024, ge=256)

    # JWT signing key. Must be overridden outside development (checked below).
    secret_key: SecretStr = SecretStr("change-me-development-only-secret-key-32b")
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_ttl_days: int = Field(default=7, ge=1, le=30)
    mfa_issuer: str = "Gyangmi Sentinel"

    # Account protection
    max_failed_logins: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)
    password_min_length: int = Field(default=12, ge=8)

    # Rate limiting for authentication endpoints (per client IP)
    auth_rate_limit_requests: int = 10
    auth_rate_limit_window_seconds: int = 60

    cors_origins: list[str] = ["http://localhost:5173"]

    @field_validator("secret_key")
    @classmethod
    def secret_key_length(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("SENTINEL_SECRET_KEY must be at least 32 characters")
        return v

    def assert_production_safe(self) -> None:
        """Refuse to start in production with development defaults."""
        if self.environment == "production":
            if "change-me" in self.secret_key.get_secret_value():
                raise RuntimeError("SENTINEL_SECRET_KEY must be set in production")
            if self.debug:
                raise RuntimeError("SENTINEL_DEBUG must be false in production")


@lru_cache
def get_settings() -> Settings:
    return Settings()
