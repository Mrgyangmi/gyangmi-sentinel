import uuid

from pydantic import EmailStr, Field

from app.schemas.common import ORMModel, StrictModel


class LoginRequest(StrictModel):
    organization: str = Field(min_length=1, max_length=63, pattern=r"^[a-z0-9-]+$")
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, min_length=6, max_length=6, pattern=r"^\d{6}$")


class RefreshRequest(StrictModel):
    refresh_token: str = Field(min_length=20, max_length=200)


class TokenResponse(ORMModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    expires_in: int


class MfaSetupResponse(ORMModel):
    secret: str
    provisioning_uri: str


class MfaCodeRequest(StrictModel):
    code: str = Field(pattern=r"^\d{6}$")


class MfaDisableRequest(StrictModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(pattern=r"^\d{6}$")


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class MeResponse(ORMModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    full_name: str
    mfa_enabled: bool
    roles: list[str]
    permissions: list[str]
