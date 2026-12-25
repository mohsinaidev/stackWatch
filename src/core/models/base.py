from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID, uuid4

from src.core.redactor import utc_now


@dataclass(kw_only=True)
class UUIDModel:
    id: UUID = field(default_factory=uuid4)


@dataclass(kw_only=True)
class TimestampModel:
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def touch(self, now: datetime | None = None) -> None:
        self.updated_at = now or utc_now()


@dataclass(kw_only=True)
class BaseModel(UUIDModel, TimestampModel):
    pass
