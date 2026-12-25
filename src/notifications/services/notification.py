from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from config.settings import Settings
from src.accounts.choices import DeviceStatus
from src.core.redactor import parse_utc_iso, redact_text, to_utc_iso, utc_now
from src.monitoring.choices import EventSeverity
from src.notifications.choices import NotificationChannel
from src.notifications.models import Notification
from src.notifications.services.fcm_token import DeviceManager
from src.notifications.services.firebase_client import FCMHttpV1Transport, PushSendResult
from src.storage.db import Database


class RateLimitExceededError(Exception):
    pass


class PushDeliveryService:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        devices: DeviceManager,
        transport: Any | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.devices = devices
        self.clock = clock
        self._transport = transport

    def _get_transport(self) -> Any | None:
        if self._transport is not None:
            return self._transport
        if not self.settings.fcm_enabled:
            return None
        if not self.settings.firebase_project_id or not self.settings.firebase_credentials_file:
            return None
        self._transport = FCMHttpV1Transport(
            self.settings.firebase_project_id,
            self.settings.firebase_credentials_file,
        )
        return self._transport

    def _build_fcm_payload(self, item: dict[str, Any]) -> dict[str, Any]:
        return {
            "data": {
                "title": str(item["title"])[:120],
                "body": str(item["body"])[:240],
                "tag": str(item["dedup_key"])[:64],
                "link": "/",
                "environment": str(item["environment"]),
                "category": str(item["category"]),
                "severity": str(item["severity"]),
                "icon": self.settings.app_origin.rstrip("/") + "/assets/mohsinaidev-192.png",
            },
            "webpush": {
                "headers": {
                    "Urgency": "high" if item["severity"] == EventSeverity.CRITICAL.value else "normal"
                },
            },
        }

    def process_pending_outbox(self, limit: int = 20) -> dict[str, int]:
        now = self.clock()
        now_iso = to_utc_iso(now)
        rows = self.db.fetch_all(
            """
            SELECT * FROM outbox_notifications
            WHERE status IN ('pending', 'retrying') AND next_attempt_at <= ?
            ORDER BY id ASC LIMIT ?
            """,
            (now_iso, limit),
        )
        stats = {"processed": 0, "accepted_by_provider": 0, "failed": 0, "retrying": 0}

        for item in rows:
            stats["processed"] += 1
            outbox_id = int(item["id"])

            transport = self._get_transport()
            if transport is None:
                self.db.execute(
                    "UPDATE outbox_notifications SET status = 'skipped_disabled', completed_at = ? WHERE id = ?",
                    (now_iso, outbox_id),
                )
                continue

            devices = self.devices.authorized_devices_for(item["environment"], item["category"])
            if not devices:
                self.db.execute(
                    "UPDATE outbox_notifications SET status = 'no_authorized_devices', completed_at = ? WHERE id = ?",
                    (now_iso, outbox_id),
                )
                continue

            payload = self._build_fcm_payload(item)
            any_retryable = False
            any_accepted = False
            for device in devices:
                send_result: PushSendResult = transport.send(device["fcm_token_value"], payload)
                outcome = (
                    "provider_accepted"
                    if send_result.accepted
                    else (
                        "invalid_registration"
                        if send_result.permanent_invalid_token
                        else ("retryable_error" if send_result.retryable else "failed")
                    )
                )
                self.db.execute(
                    """
                    INSERT INTO delivery_attempts(
                        outbox_id, device_id, attempted_at, outcome, provider_message_id, error_detail
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        outbox_id,
                        device["id"],
                        now_iso,
                        outcome,
                        send_result.provider_message_id,
                        send_result.error_detail,
                    ),
                )
                if send_result.accepted:
                    any_accepted = True
                elif send_result.permanent_invalid_token:
                    self.devices.mark_device_invalid(int(device["id"]))
                elif send_result.retryable:
                    any_retryable = True

            attempts = int(item["attempts"]) + 1
            max_attempts = int(item["max_attempts"])
            if any_retryable and attempts < max_attempts:
                backoff_seconds = min(300, 15 * (2 ** (attempts - 1)))
                next_try = to_utc_iso(now + timedelta(seconds=backoff_seconds))
                self.db.execute(
                    """
                    UPDATE outbox_notifications
                    SET status = 'retrying', attempts = ?, next_attempt_at = ?
                    WHERE id = ?
                    """,
                    (attempts, next_try, outbox_id),
                )
                stats["retrying"] += 1
            elif any_accepted:
                self.db.execute(
                    """
                    UPDATE outbox_notifications
                    SET status = 'provider_accepted', attempts = ?, completed_at = ?
                    WHERE id = ?
                    """,
                    (attempts, now_iso, outbox_id),
                )
                stats["accepted_by_provider"] += 1
            else:
                self.db.execute(
                    """
                    UPDATE outbox_notifications
                    SET status = 'failed', attempts = ?, completed_at = ?
                    WHERE id = ?
                    """,
                    (attempts, now_iso, outbox_id),
                )
                stats["failed"] += 1

        return stats

    def send_test_notification(self, device_id: int) -> dict[str, Any]:
        device = self.db.fetch_one("SELECT * FROM devices WHERE id = ?", (device_id,))
        if not device or device["status"] != DeviceStatus.ACTIVE.value or device["revoked_at"] is not None:
            return {"ok": False, "status": "device_not_active"}
        transport = self._get_transport()
        if transport is None:
            return {"ok": False, "status": "fcm_unconfigured"}

        now_iso = to_utc_iso(self.clock())
        payload = {
            "data": {
                "title": "stackWatch test notification",
                "body": "Notifications are working. You're ready to receive server alerts.",
                "tag": f"test-{device_id}-{now_iso}",
                "link": "/",
                "environment": "test",
                "category": "monitor_health",
                "severity": EventSeverity.INFORMATIONAL.value,
                "icon": self.settings.app_origin.rstrip("/") + "/assets/mohsinaidev-192.png",
            }
        }
        send_result: PushSendResult = transport.send(device["fcm_token_value"], payload)
        if send_result.permanent_invalid_token:
            self.devices.mark_device_invalid(device_id)
        return {
            "ok": send_result.accepted,
            "status": "provider_accepted" if send_result.accepted else "failed",
            "provider_message_id": send_result.provider_message_id,
            "error_detail": send_result.error_detail,
        }


class NotificationService:
    def __init__(
        self,
        push: PushDeliveryService,
        rate_limiter: Any,
        *,
        test_push_max_calls: int = 3,
        test_push_window_seconds: int = 60,
    ) -> None:
        self._push = push
        self._rate_limiter = rate_limiter
        self._test_push_max_calls = test_push_max_calls
        self._test_push_window_seconds = test_push_window_seconds

    def send_test_notification(self, device_id: int) -> dict[str, Any]:
        bucket = f"test_push:{device_id}"
        if self._rate_limiter.is_limited(
            bucket,
            max_calls=self._test_push_max_calls,
            window_seconds=self._test_push_window_seconds,
        ):
            raise RateLimitExceededError("rate_limited")
        return self._push.send_test_notification(device_id)

    def dispatch_pending_notifications(self, limit: int = 20) -> dict[str, int]:
        return self._push.process_pending_outbox(limit=limit)

    def create_notification(
        self,
        *,
        event_id: UUID | str,
        user_id: UUID | str,
        title: str,
        body: str,
        channel: NotificationChannel | str = NotificationChannel.PUSH,
    ) -> Notification:
        now = self._push.clock()
        resolved_channel = (
            channel if isinstance(channel, NotificationChannel) else NotificationChannel(str(channel))
        )
        safe_title, _ = redact_text(title, max_chars=200)
        safe_body, _ = redact_text(body, max_chars=2000)
        notification = Notification(
            event_id=event_id if isinstance(event_id, UUID) else UUID(str(event_id)),
            user_id=user_id if isinstance(user_id, UUID) else UUID(str(user_id)),
            title=safe_title,
            body=safe_body,
            channel=resolved_channel,
            created_at=now,
            updated_at=now,
        )
        now_iso = to_utc_iso(now)
        self._push.db.execute(
            """
            INSERT INTO notifications(
                id, event_id, user_id, title, body, channel, read_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                str(notification.id),
                str(notification.event_id),
                str(notification.user_id),
                notification.title,
                notification.body,
                notification.channel.value,
                now_iso,
                now_iso,
            ),
        )
        return notification

    def get_notification(self, notification_id: UUID | str) -> Notification | None:
        row = self._push.db.fetch_one(
            "SELECT * FROM notifications WHERE id = ?",
            (str(notification_id),),
        )
        return self.row_to_notification(row) if row is not None else None

    def list_notifications(
        self,
        *,
        user_id: UUID | str | None = None,
        unread_only: bool = False,
        limit: int = 50,
    ) -> list[Notification]:
        clauses: list[str] = []
        params: list[Any] = []
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(str(user_id))
        if unread_only:
            clauses.append("read_at IS NULL")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(200, max(1, limit)))
        rows = self._push.db.fetch_all(
            f"SELECT * FROM notifications {where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params),
        )
        return [self.row_to_notification(row) for row in rows]

    def mark_read(self, notification_id: UUID | str) -> Notification | None:
        notification = self.get_notification(notification_id)
        if notification is None:
            return None
        if not notification.is_read:
            now = self._push.clock()
            notification.mark_read(now)
            now_iso = to_utc_iso(now)
            self._push.db.execute(
                "UPDATE notifications SET read_at = ?, updated_at = ? WHERE id = ?",
                (now_iso, now_iso, str(notification.id)),
            )
        return notification

    @staticmethod
    def row_to_notification(row: dict[str, Any]) -> Notification:
        return Notification(
            id=UUID(str(row["id"])),
            event_id=UUID(str(row["event_id"])),
            user_id=UUID(str(row["user_id"])),
            title=str(row["title"]),
            body=str(row["body"]),
            channel=NotificationChannel(str(row["channel"])),
            read_at=parse_utc_iso(str(row["read_at"])) if row.get("read_at") else None,
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )
