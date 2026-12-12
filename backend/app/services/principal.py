import uuid
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, resolved on every request."""

    user_id: uuid.UUID
    organization_id: uuid.UUID
    session_id: uuid.UUID
    email: str
    permissions: frozenset[str] = field(default_factory=frozenset)
    ip_address: str | None = None

    def has(self, permission: str) -> bool:
        return permission in self.permissions
