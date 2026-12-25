from __future__ import annotations

from src.core.urls import URLRule
from src.permissions.api.v1.views.roles import (
    RoleCollectionView,
    RoleEventCollectionView,
    RoleEventItemView,
    RoleItemView,
)

urlpatterns: tuple[URLRule, ...] = (
    URLRule("/roles", RoleCollectionView, "role-list", ("GET", "POST")),
    URLRule("/roles/<string:role_id>", RoleItemView, "role-detail", ("GET", "PATCH", "DELETE")),
    URLRule("/roles/<string:role_id>/events", RoleEventCollectionView, "role-event-list", ("GET", "POST")),
    URLRule(
        "/roles/<string:role_id>/events/<string:event_definition_id>",
        RoleEventItemView,
        "role-event-detail",
        ("DELETE",),
    ),
)
