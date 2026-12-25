from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from config.extensions import RateLimiter
from config.settings import load_settings
from src.accounts.choices import DeviceStatus
from src.accounts.models import Device, User
from src.core.auth import hash_password, verify_password
from src.core.choices import Environment, TextChoices
from src.core.models import BaseModel, TimestampModel, UUIDModel
from src.core.redactor import to_utc_iso
from src.core.seed import (
    ALL_EVENT_NAMES,
    USER_EVENT_NAMES,
    build_seeded_catalog,
    seed_core,
    seed_roles,
    seed_superuser,
)
from src.core.seed import main as core_seed_main
from src.monitoring.choices import EventName, EventSeverity
from src.monitoring.models import Event, EventDefinition, RoleEvent
from src.notifications.choices import NotificationChannel
from src.notifications.models import Notification
from src.notifications.services.fcm_token import DeviceManager, FCMTokenService
from src.notifications.services.notification import NotificationService, PushDeliveryService
from src.permissions.commands.seed_permissions import main as seed_permissions_main
from src.permissions.commands.seed_permissions import seed_permissions
from src.permissions.models import Role
from src.storage.db import Database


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


def test_permissions_and_core_seed_commands(tmp_path: Path) -> None:
    db_path = tmp_path / "seed.sqlite3"
    db = Database(db_path)

    # Clear tables to verify independent seed_roles + seed_permissions idempotency
    db.execute("DELETE FROM role_events")
    db.execute("DELETE FROM event_definitions")
    db.execute("DELETE FROM roles")

    roles, created_roles = seed_roles(db)
    assert created_roles == 2
    assert set(roles.keys()) == {Role.ADMIN, Role.USER}

    perm_result = seed_permissions(db)
    assert len(perm_result.events) == len(EventName)
    assert perm_result.created_events == len(EventName)
    assert len(perm_result.role_events) == len(ALL_EVENT_NAMES) + len(USER_EVENT_NAMES)
    assert perm_result.created_role_events == len(ALL_EVENT_NAMES) + len(USER_EVENT_NAMES)

    # Re-running is idempotent
    perm_again = seed_permissions(db)
    assert perm_again.created_events == 0
    assert perm_again.created_role_events == 0

    # Core seed creates/updates admin superuser from Settings
    pw_hash = hash_password("SuperSecret!2026")
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"ADMIN_USERNAME=owner\nADMIN_PASSWORD_HASH='{pw_hash}'\nSQLITE_PATH={db_path}\n",
        encoding="utf-8",
    )
    settings = load_settings(environ={}, env_file=env_file)
    core_result = seed_core(db, settings)
    assert core_result.admin_user is not None
    assert core_result.admin_created is True
    assert core_result.admin_user.username == "owner"
    assert core_result.admin_user.is_active is True
    assert core_result.admin_user.role_id == core_result.roles[Role.ADMIN].id

    # CLI entrypoints succeed cleanly
    assert seed_permissions_main(["--env-file", str(env_file), "--sqlite-path", str(db_path)]) == 0
    assert core_seed_main(["--env-file", str(env_file), "--sqlite-path", str(db_path)]) == 0

    # Shell script creates/updates a superuser and updates target .env
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "create_superuser.sh"
    run = subprocess.run(
        [
            "bash",
            str(script_path),
            "--env-file",
            str(env_file),
            "--sqlite-path",
            str(db_path),
            "--username",
            "ops-admin",
            "--email",
            "ops-admin@example.com",
            "--password",
            "NewAdminPass!2026",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "ops-admin" in run.stdout
    user_row = db.fetch_one("SELECT * FROM users WHERE username = 'ops-admin'")
    assert user_row is not None
    assert bool(user_row["is_active"]) is True
    assert verify_password("NewAdminPass!2026", str(user_row["password_hash"])) is True
    updated_env = load_settings(environ={}, env_file=env_file)
    assert updated_env.admin_username == "ops-admin"
    assert verify_password("NewAdminPass!2026", updated_env.admin_password_hash) is True


def test_notification_services_use_domain_models(tmp_path: Path) -> None:
    now = datetime(2026, 12, 25, 14, 0, tzinfo=UTC)
    db_path = tmp_path / "notif.sqlite3"
    settings = load_settings(
        environ={
            "ADMIN_USERNAME": "owner",
            "ADMIN_PASSWORD_HASH": hash_password("StrongPass!2026"),
            "SESSION_SECRET": "a" * 64,
            "SQLITE_PATH": str(db_path),
            "STATE_DIRECTORY": str(tmp_path),
        }
    )
    db = Database(db_path)
    admin_user, _ = seed_superuser(
        db,
        username="owner",
        password_hash=settings.admin_password_hash,
        email="owner@example.com",
        clock=lambda: now,
    )

    devices = DeviceManager(db, settings, clock=lambda: now)
    fcm_tokens = FCMTokenService(devices)
    registered = fcm_tokens.register_token(
        fcm_token="domain-model-token-" + ("x" * 24),
        label="Admin Phone",
        platform="ios-pwa",
        environments=[Environment.PRODUCTION.value],
        user_id=admin_user.id,
    )
    assert registered["user_id"] == str(admin_user.id)

    device_model = fcm_tokens.get_device_model(int(registered["id"]))
    assert isinstance(device_model, Device)
    assert device_model.user_id == admin_user.id
    assert device_model.environments == (Environment.PRODUCTION,)
    assert device_model.status == DeviceStatus.ACTIVE
    assert device_model.is_active is True
    assert len(fcm_tokens.list_device_models()) == 1

    # Insert a domain Event row so NotificationService can persist & hydrate Notification models
    event_def_row = db.fetch_one(
        "SELECT id FROM event_definitions WHERE name = ?", (EventName.HTTP_OUTAGE.value,)
    )
    assert event_def_row is not None
    event = Event(
        event_definition_id=UUID(str(event_def_row["id"])),
        environment=Environment.PRODUCTION,
        service="api",
        severity=EventSeverity.CRITICAL,
        message="Health check failed",
        created_at=now,
        updated_at=now,
    )
    db.execute(
        """
        INSERT INTO events(id, event_definition_id, environment, service, severity, message, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(event.id),
            str(event.event_definition_id),
            event.environment.value,
            event.service,
            event.severity.value,
            event.message,
            to_utc_iso(event.created_at),
            to_utc_iso(event.updated_at),
        ),
    )

    push = PushDeliveryService(db, settings, devices, clock=lambda: now)
    notif_service = NotificationService(push, RateLimiter())
    created = notif_service.create_notification(
        event_id=event.id,
        user_id=admin_user.id,
        title="Production outage",
        body="Health check failed for api",
        channel=NotificationChannel.PUSH,
    )
    assert isinstance(created, Notification)
    assert created.channel == NotificationChannel.PUSH
    assert created.is_read is False

    unread = notif_service.list_notifications(user_id=admin_user.id, unread_only=True)
    assert len(unread) == 1
    assert unread[0].id == created.id

    marked = notif_service.mark_read(created.id)
    assert marked is not None
    assert marked.is_read is True
    assert notif_service.list_notifications(user_id=admin_user.id, unread_only=True) == []
    assert notif_service.get_notification(created.id) is not None
