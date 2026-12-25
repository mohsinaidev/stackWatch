from __future__ import annotations

from src.accounts.api.v1.views.auth import LoginView, LogoutView
from src.accounts.api.v1.views.device import (
    DeviceCollectionView,
    DeviceItemView,
    DeviceTestNotificationView,
)
from src.accounts.api.v1.views.users import UserCollectionView, UserItemView

__all__ = [
    "DeviceCollectionView",
    "DeviceItemView",
    "DeviceTestNotificationView",
    "LoginView",
    "LogoutView",
    "UserCollectionView",
    "UserItemView",
]
