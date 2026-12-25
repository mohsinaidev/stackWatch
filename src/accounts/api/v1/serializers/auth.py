from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer


class LoginSerializer(BaseSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "username": str(data.get("username", "")),
            "password": str(data.get("password", "")),
        }
