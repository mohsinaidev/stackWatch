from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError
from src.core.choices import Environment
from src.monitoring.choices import EventSeverity


class EventDefinitionSerializer(BaseSerializer):
    fields = (
        "id",
        "name",
        "description",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        if represented.get("id") is not None:
            represented["id"] = str(represented["id"])
        return represented


class EventSerializer(BaseSerializer):
    fields = (
        "id",
        "event_definition_id",
        "event_name",
        "environment",
        "service",
        "severity",
        "message",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        for key in ("id", "event_definition_id"):
            if represented.get(key) is not None:
                represented[key] = str(represented[key])
        return represented


class EventCreateSerializer(EventSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        errors: dict[str, str] = {}
        event_definition_id = str(data.get("event_definition_id") or "").strip()
        event_name = str(data.get("event_name") or "").strip()
        if not event_definition_id and not event_name:
            errors["event_definition_id"] = "Provide either event_definition_id or event_name."

        environment = str(data.get("environment") or "").strip().lower()
        if environment not in Environment.values:
            errors["environment"] = f"Environment must be one of: {', '.join(Environment.values)}."

        service = str(data.get("service") or "").strip()
        if not service:
            errors["service"] = "Service is required."

        severity = str(data.get("severity") or EventSeverity.WARNING.value).strip().lower()
        if severity not in EventSeverity.values:
            errors["severity"] = f"Severity must be one of: {', '.join(EventSeverity.values)}."

        message = str(data.get("message") or "").strip()
        if not message:
            errors["message"] = "Message is required."

        if errors:
            raise SerializerValidationError(errors)

        return {
            "event_definition_id": event_definition_id or None,
            "event_name": event_name or None,
            "environment": environment,
            "service": service[:80],
            "severity": severity,
            "message": message[:2000],
        }
