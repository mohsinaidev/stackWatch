from __future__ import annotations

from typing import Any

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.views.base import GenericAPIView
from src.notifications.api.v1.serializers.delivery import (
    OutboxDetailSerializer,
    OutboxDispatchSerializer,
    OutboxNotificationSerializer,
)


class OutboxCollectionView(GenericAPIView):
    serializer_class = OutboxNotificationSerializer

    def get(self) -> Any:
        db = get_services().db
        clauses: list[str] = []
        params: list[Any] = []

        status = request.args.get("status", "").strip().lower()
        if status:
            clauses.append("status = ?")
            params.append(status)

        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = db.fetch_all(
            f"SELECT * FROM outbox_notifications {where_sql} ORDER BY id DESC LIMIT ?",
            tuple(params),
        )
        return self.serialized_response(rows, many=True, envelope="outbox")


class OutboxItemView(GenericAPIView):
    serializer_class = OutboxDetailSerializer

    def get(self, outbox_id: int) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM outbox_notifications WHERE id = ?", (outbox_id,))
        if row is None:
            return self.error_response("not_found", 404)
        attempts = db.fetch_all(
            "SELECT * FROM delivery_attempts WHERE outbox_id = ? ORDER BY id ASC",
            (outbox_id,),
        )
        return self.serialized_response({"outbox": row, "delivery_attempts": attempts}, envelope="outbox")


class OutboxDispatchView(GenericAPIView):
    serializer_class = OutboxDispatchSerializer

    @csrf_required
    def post(self) -> Any:
        notifications = get_services().notifications
        serializer = self.get_serializer(data=request.get_json(silent=True))
        serializer.is_valid(raise_exception=True)
        stats = notifications.dispatch_pending_notifications(limit=serializer.validated_data["limit"])
        return self.serialized_response(stats, envelope="dispatch")
