from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from src.core.models.base import BaseModel
from src.core.redactor import utc_now
from src.notifications.choices import NotificationChannel


@dataclass
class Notification(BaseModel):
    event_id: UUID
    user_id: UUID
    title: str
    body: str
    channel: NotificationChannel = NotificationChannel.PUSH
    read_at: datetime | None = None

    @property
    def is_read(self) -> bool:
        return self.read_at is not None

    def mark_read(self, now: datetime | None = None) -> None:
        timestamp = now or utc_now()
        self.read_at = timestamp
        self.touch(timestamp)
