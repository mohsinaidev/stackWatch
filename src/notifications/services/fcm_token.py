from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from config.settings import NOTIFICATION_CATEGORIES, Settings
from src.accounts.choices import DeviceStatus
from src.accounts.models import Device
from src.accounts.services.enrollment import EnrollmentClosedError, EnrollmentPolicy
from src.core.choices import Environment
from src.core.redactor import parse_utc_iso, to_utc_iso, utc_now
from src.storage.db import Database, json_dumps

VALID_ENVIRONMENTS: tuple[str, ...] = tuple(sorted(Environment.values))


class DeviceSubscriptionError(ValueError):
    pass


class DeviceManager:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.clock = clock
        self.enrollment = EnrollmentPolicy(db, settings) if settings.enrollment_auto_close else None

    @staticmethod
    def _normalize_environments(
        environments: Sequence[str] | None, fallback: Sequence[str]
    ) -> tuple[str, ...]:
        source = environments if environments else fallback
        cleaned = tuple(
            sorted(
                {
                    environment_name.strip().lower()
                    for environment_name in source
                    if environment_name.strip().lower() in VALID_ENVIRONMENTS
                }
            )
        )
        if not cleaned:
            cleaned = VALID_ENVIRONMENTS
        return cleaned

    @staticmethod
    def _normalize_categories(categories: Sequence[str] | None) -> tuple[str, ...]:
        source = categories if categories else NOTIFICATION_CATEGORIES
        cleaned = tuple(
            sorted(
                {
                    category_name.strip().lower()
                    for category_name in source
                    if category_name.strip().lower() in NOTIFICATION_CATEGORIES
                }
            )
        )
        if not cleaned:
            cleaned = NOTIFICATION_CATEGORIES
        return cleaned

    def register_device(
        self,
        *,
        fcm_token: str,
        label: str = "My Phone",
        platform: str = "web",
        environments: Sequence[str] | None = None,
        categories: Sequence[str] | None = None,
        user_id: UUID | str | None = None,
        enroll_and_close: bool = False,
        allow_closed: bool = False,
    ) -> dict[str, Any]:
        token_clean = (fcm_token or "").strip()
        if len(token_clean) < 20 or len(token_clean) > 4096:
            raise DeviceSubscriptionError("Invalid FCM registration token.")

        requested_environments = self._normalize_environments(
            environments, self.settings.enabled_environment_names()
        )
        requested_categories = self._normalize_categories(categories)
        resolved_user_id = str(user_id).strip() if user_id is not None and str(user_id).strip() else None
        now = self.clock()
        now_iso = to_utc_iso(now)
        subscription_expires_at = (
            to_utc_iso(now + timedelta(seconds=self.settings.device_subscription_ttl_seconds))
            if self.settings.device_subscription_ttl_seconds
            else None
        )
        token_hash = hashlib.sha256(token_clean.encode("utf-8")).hexdigest()

        with self.db.transaction() as connection:
            if enroll_and_close and self.enrollment is not None and not allow_closed:
                policy = connection.execute("SELECT closed FROM enrollment_policy WHERE id = 1").fetchone()
                if policy is None or policy["closed"]:
                    raise EnrollmentClosedError(
                        "Enrollment is closed. Manage devices from the monitoring laptop."
                    )
            existing = connection.execute(
                "SELECT id, user_id, status, revoked_at FROM devices WHERE fcm_token_hash = ?",
                (token_hash,),
            ).fetchone()

            already_active = (
                existing is not None
                and existing["status"] == DeviceStatus.ACTIVE.value
                and existing["revoked_at"] is None
            )
            if not already_active:
                active_count = connection.execute(
                    "SELECT COUNT(*) AS cnt FROM devices WHERE status = ? AND revoked_at IS NULL",
                    (DeviceStatus.ACTIVE.value,),
                ).fetchone()["cnt"]
                if int(active_count) >= self.settings.max_devices:
                    raise DeviceSubscriptionError(
                        f"Maximum active devices limit ({self.settings.max_devices}) reached."
                    )

            if existing is not None:
                device_id = int(existing["id"])
                effective_user_id = resolved_user_id if resolved_user_id is not None else existing["user_id"]
                connection.execute(
                    """
                    UPDATE devices
                    SET user_id = ?, label = ?, platform = ?, environments_json = ?, categories_json = ?,
                        status = ?, last_seen_at = ?, subscription_expires_at = ?, revoked_at = NULL
                    WHERE id = ?
                    """,
                    (
                        effective_user_id,
                        (label or "My Phone").strip()[:80],
                        (platform or "web").strip()[:40],
                        json_dumps(list(requested_environments)),
                        json_dumps(list(requested_categories)),
                        DeviceStatus.ACTIVE.value,
                        now_iso,
                        subscription_expires_at,
                        device_id,
                    ),
                )
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO devices(
                        user_id, label, platform, fcm_token_hash, fcm_token_value,
                        environments_json, categories_json, status,
                        created_at, last_seen_at, subscription_expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        resolved_user_id,
                        (label or "My Phone").strip()[:80],
                        (platform or "web").strip()[:40],
                        token_hash,
                        token_clean,
                        json_dumps(list(requested_environments)),
                        json_dumps(list(requested_categories)),
                        DeviceStatus.ACTIVE.value,
                        now_iso,
                        now_iso,
                        subscription_expires_at,
                    ),
                )
                assert cursor.lastrowid is not None
                device_id = int(cursor.lastrowid)

            if enroll_and_close and self.enrollment is not None:
                active_count = connection.execute(
                    "SELECT COUNT(*) FROM devices WHERE status = 'active' AND revoked_at IS NULL"
                ).fetchone()[0]
                if active_count >= self.settings.max_devices:
                    self.enrollment.close_in_transaction(connection)

        device = self.get_device(device_id)
        assert device is not None
        return device

    def get_device(self, device_id: int) -> dict[str, Any] | None:
        row = self.db.fetch_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        return self._sanitize_device(row) if row else None

    def get_device_model(self, device_id: int) -> Device | None:
        row = self.db.fetch_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        return self.to_model(row) if row else None

    def list_devices(self) -> list[dict[str, Any]]:
        rows = self.db.fetch_all("SELECT * FROM devices WHERE revoked_at IS NULL ORDER BY id DESC")
        return [self._sanitize_device(row) for row in rows]

    def list_device_models(self) -> list[Device]:
        rows = self.db.fetch_all("SELECT * FROM devices WHERE revoked_at IS NULL ORDER BY id DESC")
        return [self.to_model(row) for row in rows]

    def revoke_device(self, device_id: int) -> bool:
        now_iso = to_utc_iso(self.clock())
        with self.db.transaction() as connection:
            changed = connection.execute(
                "UPDATE devices SET status = ?, revoked_at = ? WHERE id = ?",
                (DeviceStatus.REVOKED.value, now_iso, device_id),
            ).rowcount
        return changed > 0

    def mark_device_invalid(self, device_id: int) -> None:
        self.db.execute(
            "UPDATE devices SET status = ? WHERE id = ?",
            (DeviceStatus.INVALID_TOKEN.value, device_id),
        )

    def authorized_devices_for(self, environment: str, category: str) -> list[dict[str, Any]]:
        now = self.clock()
        rows = self.db.fetch_all(
            "SELECT * FROM devices WHERE status = ? AND revoked_at IS NULL",
            (DeviceStatus.ACTIVE.value,),
        )
        authorized: list[dict[str, Any]] = []
        for row in rows:
            if row["subscription_expires_at"] and parse_utc_iso(row["subscription_expires_at"]) <= now:
                continue
            subscribed_environments = set(json.loads(row["environments_json"]))
            subscribed_categories = set(json.loads(row["categories_json"]))
            if environment in subscribed_environments and category in subscribed_categories:
                authorized.append(row)
        return authorized

    @staticmethod
    def to_model(row: dict[str, Any]) -> Device:
        raw_envs = json.loads(row["environments_json"]) if row.get("environments_json") else []
        parsed_envs = tuple(
            Environment(env) for env in raw_envs if isinstance(env, str) and env in Environment.values
        )
        raw_status = str(row.get("status", DeviceStatus.ACTIVE.value))
        status = DeviceStatus(raw_status) if raw_status in DeviceStatus.values else DeviceStatus.ACTIVE
        raw_user_id = row.get("user_id")
        parsed_user_id = UUID(str(raw_user_id)) if raw_user_id else None
        revoked_at = parse_utc_iso(str(row["revoked_at"])) if row.get("revoked_at") else None
        created_at = parse_utc_iso(str(row["created_at"])) if row.get("created_at") else utc_now()
        updated_at = parse_utc_iso(str(row["last_seen_at"])) if row.get("last_seen_at") else created_at
        return Device(
            token=str(row["fcm_token_value"]),
            user_id=parsed_user_id,
            environments=parsed_envs,
            status=status,
            revoked_at=revoked_at,
            created_at=created_at,
            updated_at=updated_at,
        )

    @staticmethod
    def _sanitize_device(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "user_id": row.get("user_id"),
            "label": row["label"],
            "platform": row["platform"],
            "token_fingerprint": row["fcm_token_hash"][:12],
            "environments": json.loads(row["environments_json"]),
            "categories": json.loads(row["categories_json"]),
            "status": row["status"],
            "created_at": row["created_at"],
            "last_seen_at": row["last_seen_at"],
            "subscription_expires_at": row["subscription_expires_at"],
            "revoked_at": row["revoked_at"],
        }


class FCMTokenService:
    def __init__(self, devices: DeviceManager) -> None:
        self._devices = devices

    def list_tokens(self) -> list[dict[str, Any]]:
        return self._devices.list_devices()

    def list_device_models(self) -> list[Device]:
        return self._devices.list_device_models()

    def get_token(self, device_id: int) -> dict[str, Any] | None:
        return self._devices.get_device(device_id)

    def get_device_model(self, device_id: int) -> Device | None:
        return self._devices.get_device_model(device_id)

    def register_token(
        self,
        *,
        fcm_token: str,
        label: str = "My Phone",
        platform: str = "web",
        environments: Sequence[str] | None = None,
        categories: Sequence[str] | None = None,
        user_id: UUID | str | None = None,
        enroll_and_close: bool = False,
        allow_closed: bool = False,
    ) -> dict[str, Any]:
        return self._devices.register_device(
            fcm_token=fcm_token,
            label=label,
            platform=platform,
            environments=environments,
            categories=categories,
            user_id=user_id,
            enroll_and_close=enroll_and_close,
            allow_closed=allow_closed,
        )

    def revoke_token(self, device_id: int) -> bool:
        return self._devices.revoke_device(device_id)
