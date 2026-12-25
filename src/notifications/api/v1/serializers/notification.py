from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError
from src.notifications.choices import NotificationChannel


class NotificationSerializer(BaseSerializer):
    fields = (
        "id",
        "event_id",
        "user_id",
        "title",
        "body",
        "channel",
        "is_read",
        "read_at",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        for key in ("id", "event_id", "user_id"):
            if represented.get(key) is not None:
                represented[key] = str(represented[key])
        represented["is_read"] = represented.get("read_at") is not None
        return represented


class NotificationCreateSerializer(NotificationSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        errors: dict[str, str] = {}

        event_id = str(data.get("event_id") or "").strip()
        if not event_id:
            errors["event_id"] = "event_id is required."

        user_id = str(data.get("user_id") or "").strip()
        if not user_id:
            errors["user_id"] = "user_id is required."

        title = str(data.get("title") or "").strip()
        if not title:
            errors["title"] = "Title is required."

        body = str(data.get("body") or "").strip()
        if not body:
            errors["body"] = "Body is required."

        channel = str(data.get("channel") or NotificationChannel.PUSH.value).strip().lower()
        if channel not in NotificationChannel.values:
            errors["channel"] = f"Channel must be one of: {', '.join(NotificationChannel.values)}."

        if errors:
            raise SerializerValidationError(errors)

        return {
            "event_id": event_id,
            "user_id": user_id,
            "title": title[:200],
            "body": body[:2000],
            "channel": channel,
        }
