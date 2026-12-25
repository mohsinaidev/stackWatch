from __future__ import annotations

from typing import Any
from uuid import uuid4

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.serializers.base import SerializerValidationError
from src.core.api.v1.views.base import GenericAPIView
from src.core.redactor import redact_text, to_utc_iso, utc_now
from src.monitoring.api.v1.serializers.event import (
    EventCreateSerializer,
    EventDefinitionSerializer,
)


class EventDefinitionCollectionView(GenericAPIView):
    serializer_class = EventDefinitionSerializer

    def get(self) -> Any:
        db = get_services().db
        rows = db.fetch_all("SELECT * FROM event_definitions ORDER BY name ASC")
        return self.serialized_response(rows, many=True, envelope="event_definitions")


class EventCollectionView(GenericAPIView):
    serializer_class = EventCreateSerializer

    def get(self) -> Any:
        db = get_services().db
        clauses: list[str] = []
        params: list[Any] = []

        environment = request.args.get("environment", "").strip().lower()
        if environment:
            clauses.append("e.environment = ?")
            params.append(environment)

        severity = request.args.get("severity", "").strip().lower()
        if severity:
            clauses.append("e.severity = ?")
            params.append(severity)

        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = db.fetch_all(
            f"""
            SELECT e.*, ed.name AS event_name
            FROM events e
            JOIN event_definitions ed ON ed.id = e.event_definition_id
            {where_sql}
            ORDER BY e.created_at DESC
            LIMIT ?
            """,
            tuple(params),
        )
        return self.serialized_response(rows, many=True, envelope="events")

    @csrf_required
    def post(self) -> Any:
        db = get_services().db
        serializer = self.get_serializer(data=request.get_json(silent=True))
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        validated = serializer.validated_data
        if validated["event_definition_id"]:
            event_def = db.fetch_one(
                "SELECT * FROM event_definitions WHERE id = ?",
                (validated["event_definition_id"],),
            )
        else:
            event_def = db.fetch_one(
                "SELECT * FROM event_definitions WHERE name = ?",
                (validated["event_name"],),
            )
        if event_def is None:
            return self.error_response("event_definition_not_found", 404)

        event_id = str(uuid4())
        now_iso = to_utc_iso(utc_now())
        safe_message, _ = redact_text(validated["message"], max_chars=2000)
        db.execute(
            """
            INSERT INTO events(
                id, event_definition_id, environment, service, severity,
                message, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_def["id"],
                validated["environment"],
                validated["service"],
                validated["severity"],
                safe_message,
                now_iso,
                now_iso,
            ),
        )
        created = db.fetch_one(
            """
            SELECT e.*, ed.name AS event_name
            FROM events e
            JOIN event_definitions ed ON ed.id = e.event_definition_id
            WHERE e.id = ?
            """,
            (event_id,),
        )
        return self.serialized_response(created, envelope="event", status_code=201)


class EventItemView(GenericAPIView):
    serializer_class = EventCreateSerializer

    def get(self, event_id: str) -> Any:
        db = get_services().db
        row = db.fetch_one(
            """
            SELECT e.*, ed.name AS event_name
            FROM events e
            JOIN event_definitions ed ON ed.id = e.event_definition_id
            WHERE e.id = ?
            """,
            (event_id,),
        )
        if row is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(row, envelope="event")
