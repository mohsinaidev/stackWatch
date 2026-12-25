from __future__ import annotations

from src.core.choices import TextChoices


class DeviceStatus(TextChoices):
    ACTIVE = "active", "Active"
    REVOKED = "revoked", "Revoked"
    INVALID_TOKEN = "invalid_token", "Invalid Token"
