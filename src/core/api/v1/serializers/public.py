from __future__ import annotations

from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer


class HealthCheckSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        return {"status": str(instance or "ok")}


class WebManifestSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        icon_urls: list[tuple[int, str]] = instance
        return {
            "name": "stackWatch",
            "short_name": "stackWatch",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "background_color": "#0d1117",
            "theme_color": "#161b22",
            "description": "Server log and alert push notifications",
            "icons": [
                {
                    "src": icon_url,
                    "sizes": f"{size}x{size}",
                    "type": "image/png",
                    "purpose": "any",
                }
                for size, icon_url in icon_urls
            ],
        }
