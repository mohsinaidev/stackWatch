from __future__ import annotations

from enum import EnumType, StrEnum
from typing import Any, Self


class ChoicesType(EnumType):
    @property
    def choices(cls) -> list[tuple[str, str]]:
        members: list[Any] = list(cls.__members__.values())
        return [(str(member.value), str(member.label)) for member in members]

    @property
    def values(cls) -> list[str]:
        members: list[Any] = list(cls.__members__.values())
        return [str(member.value) for member in members]

    @property
    def labels(cls) -> list[str]:
        members: list[Any] = list(cls.__members__.values())
        return [str(member.label) for member in members]

    @property
    def names(cls) -> list[str]:
        return list(cls.__members__.keys())


class TextChoices(StrEnum, metaclass=ChoicesType):
    """Pure-Python equivalent of Django's models.TextChoices."""

    label: str

    def __new__(cls, value: str, label: str | None = None) -> Self:
        obj = str.__new__(cls, value)
        obj._value_ = value
        obj.label = label if label is not None else value.replace("_", " ").title()
        return obj


class Environment(TextChoices):
    LOCAL = "local", "Local"
    STAGING = "staging", "Staging"
    PRODUCTION = "production", "Production"
