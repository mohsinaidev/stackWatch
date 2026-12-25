from __future__ import annotations

from dataclasses import dataclass

from src.core.models.base import BaseModel


@dataclass
class Role(BaseModel):
    ADMIN = "Admin"
    USER = "User"

    name: str
    description: str = ""
    is_active: bool = True

    def __str__(self) -> str:
        return self.name

    @property
    def is_admin(self) -> bool:
        return self.name == self.ADMIN

    @property
    def is_user(self) -> bool:
        return self.name == self.USER
