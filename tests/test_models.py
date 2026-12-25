from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from src.accounts.choices import DeviceStatus
from src.accounts.models import Device, User
from src.core.choices import Environment, TextChoices
from src.core.models import BaseModel, TimestampModel, UUIDModel
from src.core.seed import ALL_EVENT_NAMES, USER_EVENT_NAMES, build_seeded_catalog
from src.monitoring.choices import EventName, EventSeverity
from src.monitoring.models import Event, EventDefinition, RoleEvent
from src.notifications.choices import NotificationChannel
from src.notifications.models import Notification
from src.permissions.models import Role


def test_text_choices_enums() -> None:
    assert issubclass(Environment, TextChoices)
    assert Environment.PRODUCTION == "production"
    assert str(Environment.PRODUCTION) == "production"
    assert Environment.PRODUCTION.label == "Production"
    assert Environment("staging") is Environment.STAGING
    assert Environment.choices == [
        ("local", "Local"),
        ("staging", "Staging"),
        ("production", "Production"),
    ]
    assert Environment.values == ["local", "staging", "production"]
    assert Environment.labels == ["Local", "Staging", "Production"]
    assert Environment.names == ["LOCAL", "STAGING", "PRODUCTION"]

    assert DeviceStatus.INVALID_TOKEN.label == "Invalid Token"
    assert EventSeverity.CRITICAL.label == "Critical"
    assert EventName.HTTP_5XX_SPIKE.label == "HTTP 5xx Spike"
    assert NotificationChannel.IN_APP.label == "In-App"


def test_base_model_uuid_and_timestamps() -> None:
    model = BaseModel()
    assert isinstance(model, UUIDModel)
    assert isinstance(model, TimestampModel)
    assert isinstance(model.id, UUID)
    assert model.created_at.tzinfo is UTC
    assert model.updated_at.tzinfo is UTC

    later = model.created_at + timedelta(seconds=30)
    model.touch(later)
    assert model.updated_at == later


def test_role_model() -> None:
    admin = Role(name=Role.ADMIN, description="Full access")
    user_role = Role(name=Role.USER, description="Standard user")
    inactive = Role(name=Role.USER, is_active=False)

    assert str(admin) == "Admin"
    assert str(user_role) == "User"
    assert admin.is_admin is True
    assert admin.is_user is False
    assert user_role.is_admin is False
    assert user_role.is_user is True
    assert user_role.is_active is True
    assert inactive.is_active is False


def test_user_and_device_models() -> None:
    now = datetime.now(UTC)
    user_role = Role(name=Role.USER)

    invited_user = User(
        username="ops",
        email="ops@example.com",
        role_id=user_role.id,
    )
    assert str(invited_user) == "ops"
    assert invited_user.role_id == user_role.id
    assert invited_user.is_active is False
    assert invited_user.last_login_at is None

    invited_user.password_hash = "scrypt$16384$8$1$salt$hash"
    invited_user.is_active = True
    invited_user.last_login_at = now
    assert invited_user.is_active is True
    assert invited_user.last_login_at == now

    device = Device(
        token="raw-fcm-token",
        user_id=invited_user.id,
        environments=(Environment.PRODUCTION, Environment.STAGING),
    )
    assert device.user_id == invited_user.id
    assert device.environments == (Environment.PRODUCTION, Environment.STAGING)
    assert device.is_active is True

    device.status = DeviceStatus.REVOKED
    device.revoked_at = now
    assert device.is_active is False


def test_event_models_and_seeded_catalog() -> None:
    catalog = build_seeded_catalog()
    assert set(catalog.roles.keys()) == {Role.ADMIN, Role.USER}
    assert len(catalog.events) == len(EventName)
    outage_def = catalog.events[EventName.HTTP_OUTAGE.value]
    assert str(outage_def) == EventName.HTTP_OUTAGE.value
    assert isinstance(outage_def, EventDefinition)

    admin = catalog.roles[Role.ADMIN]
    user_role = catalog.roles[Role.USER]

    admin_links = [link for link in catalog.role_events if link.role_id == admin.id]
    user_links = [link for link in catalog.role_events if link.role_id == user_role.id]
    assert len(admin_links) == len(ALL_EVENT_NAMES)
    assert len(user_links) == len(USER_EVENT_NAMES)
    assert all(isinstance(link, RoleEvent) for link in user_links)

    spike_def = catalog.events[EventName.HTTP_5XX_SPIKE.value]
    event = Event(
        event_definition_id=spike_def.id,
        environment=Environment.PRODUCTION,
        service="api",
        severity=EventSeverity.CRITICAL,
        message="502 Bad Gateway spike",
    )
    assert event.event_definition_id == spike_def.id
    assert event.environment == Environment.PRODUCTION


def test_notification_model_links_to_event() -> None:
    now = datetime.now(UTC)
    role = Role(name=Role.USER)
    user = User(username="ops", email="ops@example.com", role_id=role.id, is_active=True)
    event_def = EventDefinition(name=EventName.HTTP_OUTAGE.value, description="HTTP health probe failed")
    event = Event(
        event_definition_id=event_def.id,
        environment=Environment.PRODUCTION,
        service="api",
        severity=EventSeverity.CRITICAL,
        message="Health check failed",
    )

    notification = Notification(
        event_id=event.id,
        user_id=user.id,
        title="Production API outage",
        body="Health check failed",
        channel=NotificationChannel.PUSH,
    )
    assert isinstance(notification, BaseModel)
    assert notification.event_id == event.id
    assert notification.user_id == user.id
    assert notification.is_read is False

    later = now + timedelta(minutes=2)
    notification.mark_read(later)
    assert notification.is_read is True
    assert notification.read_at == later
    assert notification.updated_at == later
