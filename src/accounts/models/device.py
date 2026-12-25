from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from src.accounts.choices import DeviceStatus
from src.core.choices import Environment
from src.core.models.base import BaseModel


@dataclass
class Device(BaseModel):
    token: str
    user_id: UUID | None = None
    environments: tuple[Environment, ...] = ()
    status: DeviceStatus = DeviceStatus.ACTIVE
    revoked_at: datetime | None = None

    @property
    def is_active(self) -> bool:
        return self.status == DeviceStatus.ACTIVE and self.revoked_at is None
