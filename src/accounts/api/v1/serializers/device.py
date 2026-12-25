from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer


class DeviceSerializer(BaseSerializer):
    fields = (
        "id",
        "label",
        "platform",
        "token_fingerprint",
        "environments",
        "categories",
        "status",
        "created_at",
        "last_seen_at",
        "subscription_expires_at",
        "revoked_at",
    )


class DeviceRegistrationSerializer(DeviceSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        raw_environments = data.get("environments")
        raw_categories = data.get("categories")
        return {
            "fcm_token": str(data.get("fcm_token", "")),
            "label": str(data.get("label", "My Phone")),
            "platform": str(data.get("platform", "web")),
            "environments": raw_environments if isinstance(raw_environments, list) else None,
            "categories": raw_categories if isinstance(raw_categories, list) else None,
        }


class DeviceRevocationSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        return {"revoked": True, "device_id": int(instance)}


class TestNotificationSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        result = instance if isinstance(instance, dict) else {}
        serialized: dict[str, Any] = {
            "ok": bool(result.get("ok", False)),
            "status": str(result.get("status", "failed")),
        }
        if "provider_message_id" in result:
            serialized["provider_message_id"] = result["provider_message_id"]
        if "error_detail" in result:
            serialized["error_detail"] = result["error_detail"]
        return serialized
