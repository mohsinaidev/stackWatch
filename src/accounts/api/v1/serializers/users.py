from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError
from src.core.auth import hash_password


class UserSerializer(BaseSerializer):
    fields = (
        "id",
        "username",
        "email",
        "role_id",
        "is_active",
        "last_login_at",
        "created_at",
        "updated_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        represented = super().to_representation(instance)
        represented["id"] = str(represented["id"]) if represented["id"] is not None else None
        represented["role_id"] = str(represented["role_id"]) if represented["role_id"] is not None else None
        represented["is_active"] = bool(represented["is_active"])
        return represented


class UserWriteSerializer(UserSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        partial = bool(self.context.get("partial", False))
        errors: dict[str, str] = {}
        cleaned: dict[str, Any] = {}

        if not partial or "username" in data:
            username = str(data.get("username", "")).strip()
            if not username:
                errors["username"] = "Username is required."
            else:
                cleaned["username"] = username[:80]

        if not partial or "email" in data:
            email = str(data.get("email", "")).strip().lower()
            if not email or "@" not in email:
                errors["email"] = "A valid email address is required."
            else:
                cleaned["email"] = email[:254]

        if "password" in data and data.get("password") is not None:
            raw_password = str(data["password"])
            if raw_password:
                try:
                    cleaned["password_hash"] = hash_password(raw_password)
                except ValueError as exc:
                    errors["password"] = str(exc)
            elif not partial:
                cleaned["password_hash"] = ""
        elif not partial:
            cleaned["password_hash"] = ""

        if "role_id" in data:
            raw_role_id = data.get("role_id")
            cleaned["role_id"] = str(raw_role_id).strip() if raw_role_id else None
        elif not partial:
            cleaned["role_id"] = None

        if "is_active" in data:
            cleaned["is_active"] = bool(data["is_active"])
        elif not partial:
            cleaned["is_active"] = False

        if errors:
            raise SerializerValidationError(errors)
        return cleaned


class UserDeletionSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        return {"deleted": True, "user_id": str(instance)}
