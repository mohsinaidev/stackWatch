from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from src.core.models.base import BaseModel


@dataclass
class User(BaseModel):
    username: str
    email: str
    password_hash: str = ""
    role_id: UUID | None = None
    is_active: bool = False
    last_login_at: datetime | None = None

    def __str__(self) -> str:
        return self.username
