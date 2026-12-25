from __future__ import annotations

from src.accounts.api.v1.views.auth import LoginView, LogoutView
from src.accounts.api.v1.views.device import (
    DeviceCollectionView,
    DeviceItemView,
    DeviceTestNotificationView,
)
from src.accounts.api.v1.views.users import UserCollectionView, UserItemView
from src.core.urls import URLRule

auth_urlpatterns: tuple[URLRule, ...] = (
    URLRule("/login", LoginView, "login", ("GET", "POST")),
    URLRule("/logout", LogoutView, "logout", ("POST",)),
)

device_urlpatterns: tuple[URLRule, ...] = (
    URLRule("/devices", DeviceCollectionView, "device-list", ("GET", "POST")),
    URLRule("/devices/<int:device_id>", DeviceItemView, "device-detail", ("DELETE",)),
    URLRule(
        "/devices/<int:device_id>/test",
        DeviceTestNotificationView,
        "device-test-notification",
        ("POST",),
    ),
)

user_urlpatterns: tuple[URLRule, ...] = (
    URLRule("/users", UserCollectionView, "user-list", ("GET", "POST")),
    URLRule("/users/<string:user_id>", UserItemView, "user-detail", ("GET", "PATCH", "DELETE")),
)

urlpatterns: tuple[URLRule, ...] = (*auth_urlpatterns, *device_urlpatterns, *user_urlpatterns)
