from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from src.core.choices import Environment
from src.core.models.base import BaseModel
from src.monitoring.choices import EventSeverity


@dataclass
class EventDefinition(BaseModel):
    name: str
    description: str = ""

    def __str__(self) -> str:
        return self.name


@dataclass
class RoleEvent(BaseModel):
    role_id: UUID
    event_definition_id: UUID


@dataclass
class Event(BaseModel):
    event_definition_id: UUID
    environment: Environment
    service: str
    severity: EventSeverity
    message: str
