from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError


class RoleSerializer(BaseSerializer):
    fields = (
        "id",
        "name",
        "description",
        "is_active",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        represented["id"] = str(represented["id"]) if represented["id"] is not None else None
        represented["is_active"] = bool(represented["is_active"])
        return represented


class RoleWriteSerializer(RoleSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        partial = bool(self.context.get("partial", False))
        errors: dict[str, str] = {}
        cleaned: dict[str, Any] = {}

        if not partial or "name" in data:
            name = str(data.get("name", "")).strip()
            if not name:
                errors["name"] = "Role name is required."
            else:
                cleaned["name"] = name[:80]

        if "description" in data:
            cleaned["description"] = str(data.get("description") or "").strip()[:300]
        elif not partial:
            cleaned["description"] = ""

        if "is_active" in data:
            cleaned["is_active"] = bool(data["is_active"])
        elif not partial:
            cleaned["is_active"] = True

        if errors:
            raise SerializerValidationError(errors)
        return cleaned


class RoleDeletionSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        return {"deleted": True, "role_id": str(instance)}


class RoleEventSerializer(BaseSerializer):
    fields = (
        "id",
        "role_id",
        "event_definition_id",
        "event_name",
        "event_description",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        for key in ("id", "role_id", "event_definition_id"):
            if represented.get(key) is not None:
                represented[key] = str(represented[key])
        return represented


class RoleEventGrantSerializer(RoleEventSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        event_definition_id = str(data.get("event_definition_id") or "").strip()
        event_name = str(data.get("event_name") or "").strip()
        if not event_definition_id and not event_name:
            raise SerializerValidationError(
                {"event_definition_id": "Provide either event_definition_id or event_name."}
            )
        return {
            "event_definition_id": event_definition_id or None,
            "event_name": event_name or None,
        }


class RoleEventRevocationSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        payload = instance if isinstance(instance, dict) else {}
        return {
            "revoked": True,
            "role_id": str(payload.get("role_id", "")),
            "event_definition_id": str(payload.get("event_definition_id", "")),
        }
