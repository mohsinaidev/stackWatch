from __future__ import annotations

from typing import Any
from uuid import uuid4

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.serializers.base import SerializerValidationError
from src.core.api.v1.views.base import GenericAPIView
from src.core.redactor import redact_text, to_utc_iso, utc_now
from src.notifications.api.v1.serializers.notification import (
    NotificationCreateSerializer,
    NotificationSerializer,
)


class NotificationCollectionView(GenericAPIView):
    serializer_class = NotificationCreateSerializer

    def get(self) -> Any:
        db = get_services().db
        clauses: list[str] = []
        params: list[Any] = []

        user_id = request.args.get("user_id", "").strip()
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)

        if request.args.get("unread_only", "").strip().lower() in {"1", "true", "yes"}:
            clauses.append("read_at IS NULL")

        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = db.fetch_all(
            f"SELECT * FROM notifications {where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params),
        )
        return self.serialized_response(rows, many=True, envelope="notifications")

    @csrf_required
    def post(self) -> Any:
        db = get_services().db
        serializer = self.get_serializer(data=request.get_json(silent=True))
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        validated = serializer.validated_data
        if db.fetch_one("SELECT id FROM events WHERE id = ?", (validated["event_id"],)) is None:
            return self.error_response("event_not_found", 404)
        if db.fetch_one("SELECT id FROM users WHERE id = ?", (validated["user_id"],)) is None:
            return self.error_response("user_not_found", 404)

        notification_id = str(uuid4())
        now_iso = to_utc_iso(utc_now())
        safe_title, _ = redact_text(validated["title"], max_chars=200)
        safe_body, _ = redact_text(validated["body"], max_chars=2000)
        db.execute(
            """
            INSERT INTO notifications(
                id, event_id, user_id, title, body, channel, read_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                notification_id,
                validated["event_id"],
                validated["user_id"],
                safe_title,
                safe_body,
                validated["channel"],
                now_iso,
                now_iso,
            ),
        )
        created = db.fetch_one("SELECT * FROM notifications WHERE id = ?", (notification_id,))
        return self.serialized_response(created, envelope="notification", status_code=201)


class NotificationItemView(GenericAPIView):
    serializer_class = NotificationSerializer

    def get(self, notification_id: str) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM notifications WHERE id = ?", (notification_id,))
        if row is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(row, envelope="notification")


class NotificationReadView(GenericAPIView):
    serializer_class = NotificationSerializer

    @csrf_required
    def post(self, notification_id: str) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM notifications WHERE id = ?", (notification_id,))
        if row is None:
            return self.error_response("not_found", 404)
        now_iso = to_utc_iso(utc_now())
        if row["read_at"] is None:
            db.execute(
                "UPDATE notifications SET read_at = ?, updated_at = ? WHERE id = ?",
                (now_iso, now_iso, notification_id),
            )
        updated = db.fetch_one("SELECT * FROM notifications WHERE id = ?", (notification_id,))
        return self.serialized_response(updated, envelope="notification")
