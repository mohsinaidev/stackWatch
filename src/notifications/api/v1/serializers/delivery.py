from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer


class DeliveryAttemptSerializer(BaseSerializer):
    fields = (
        "id",
        "outbox_id",
        "device_id",
        "attempted_at",
        "outcome",
        "provider_message_id",
        "error_detail",
    )


class OutboxNotificationSerializer(BaseSerializer):
    fields = (
        "id",
        "dedup_key",
        "incident_id",
        "environment",
        "category",
        "severity",
        "title",
        "body",
        "link_path",
        "status",
        "attempts",
        "max_attempts",
        "next_attempt_at",
        "created_at",
        "completed_at",
    )


class OutboxDetailSerializer(OutboxNotificationSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        payload = instance if isinstance(instance, dict) else {}
        outbox_row = payload.get("outbox", payload)
        attempts = payload.get("delivery_attempts", [])
        represented = super().to_representation(outbox_row)
        represented["delivery_attempts"] = DeliveryAttemptSerializer(attempts, many=True).data
        return represented


class OutboxDispatchSerializer(BaseSerializer):
    fields = (
        "processed",
        "accepted_by_provider",
        "failed",
        "retrying",
    )

    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        raw_limit = data.get("limit", 20)
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            limit = 20
        return {"limit": min(100, max(1, limit))}
