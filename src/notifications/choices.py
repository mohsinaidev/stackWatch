from __future__ import annotations

from src.core.choices import TextChoices


class NotificationChannel(TextChoices):
    PUSH = "push", "Push"
    EMAIL = "email", "Email"
    IN_APP = "in_app", "In-App"
