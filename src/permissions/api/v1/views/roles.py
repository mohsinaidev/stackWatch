from __future__ import annotations

import sqlite3
from typing import Any
from uuid import uuid4

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.serializers.base import SerializerValidationError
from src.core.api.v1.views.base import GenericAPIView
from src.core.redactor import to_utc_iso, utc_now
from src.permissions.api.v1.serializers.roles import (
    RoleDeletionSerializer,
    RoleEventGrantSerializer,
    RoleEventRevocationSerializer,
    RoleWriteSerializer,
)


class RoleCollectionView(GenericAPIView):
    serializer_class = RoleWriteSerializer

    def get(self) -> Any:
        db = get_services().db
        rows = db.fetch_all("SELECT * FROM roles ORDER BY name ASC")
        return self.serialized_response(rows, many=True, envelope="roles")

    @csrf_required
    def post(self) -> Any:
        db = get_services().db
        serializer = self.get_serializer(data=request.get_json(silent=True))
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        validated = serializer.validated_data
        role_id = str(uuid4())
        now_iso = to_utc_iso(utc_now())
        try:
            db.execute(
                """
                INSERT INTO roles(id, name, description, is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    role_id,
                    validated["name"],
                    validated["description"],
                    1 if validated["is_active"] else 0,
                    now_iso,
                    now_iso,
                ),
            )
        except sqlite3.IntegrityError:
            return self.error_response("role_already_exists", 409)

        created = db.fetch_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        return self.serialized_response(created, envelope="role", status_code=201)


class RoleItemView(GenericAPIView):
    serializer_class = RoleWriteSerializer

    def get(self, role_id: str) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        if row is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(row, envelope="role")

    @csrf_required
    def patch(self, role_id: str) -> Any:
        db = get_services().db
        existing = db.fetch_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        if existing is None:
            return self.error_response("not_found", 404)

        serializer = self.get_serializer(
            data=request.get_json(silent=True),
            context={"partial": True},
        )
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        validated = serializer.validated_data
        now_iso = to_utc_iso(utc_now())
        try:
            db.execute(
                """
                UPDATE roles
                SET name = ?, description = ?, is_active = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    validated.get("name", existing["name"]),
                    validated.get("description", existing["description"]),
                    1 if validated.get("is_active", bool(existing["is_active"])) else 0,
                    now_iso,
                    role_id,
                ),
            )
        except sqlite3.IntegrityError:
            return self.error_response("role_already_exists", 409)

        updated = db.fetch_one("SELECT * FROM roles WHERE id = ?", (role_id,))
        return self.serialized_response(updated, envelope="role")

    @csrf_required
    def delete(self, role_id: str) -> Any:
        db = get_services().db
        with db.transaction() as connection:
            changed = connection.execute("DELETE FROM roles WHERE id = ?", (role_id,)).rowcount
        if changed == 0:
            return self.error_response("not_found", 404)
        return self.serialized_response(role_id, serializer_class=RoleDeletionSerializer)


class RoleEventCollectionView(GenericAPIView):
    serializer_class = RoleEventGrantSerializer

    def get(self, role_id: str) -> Any:
        db = get_services().db
        if db.fetch_one("SELECT id FROM roles WHERE id = ?", (role_id,)) is None:
            return self.error_response("not_found", 404)
        rows = db.fetch_all(
            """
            SELECT re.*, ed.name AS event_name, ed.description AS event_description
            FROM role_events re
            JOIN event_definitions ed ON ed.id = re.event_definition_id
            WHERE re.role_id = ?
            ORDER BY ed.name ASC
            """,
            (role_id,),
        )
        return self.serialized_response(rows, many=True, envelope="role_events")

    @csrf_required
    def post(self, role_id: str) -> Any:
        db = get_services().db
        if db.fetch_one("SELECT id FROM roles WHERE id = ?", (role_id,)) is None:
            return self.error_response("not_found", 404)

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

        link_id = str(uuid4())
        now_iso = to_utc_iso(utc_now())
        db.execute(
            """
            INSERT OR IGNORE INTO role_events(id, role_id, event_definition_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (link_id, role_id, event_def["id"], now_iso, now_iso),
        )
        row = db.fetch_one(
            """
            SELECT re.*, ed.name AS event_name, ed.description AS event_description
            FROM role_events re
            JOIN event_definitions ed ON ed.id = re.event_definition_id
            WHERE re.role_id = ? AND re.event_definition_id = ?
            """,
            (role_id, event_def["id"]),
        )
        return self.serialized_response(row, envelope="role_event", status_code=201)


class RoleEventItemView(GenericAPIView):
    serializer_class = RoleEventRevocationSerializer

    @csrf_required
    def delete(self, role_id: str, event_definition_id: str) -> Any:
        db = get_services().db
        with db.transaction() as connection:
            changed = connection.execute(
                "DELETE FROM role_events WHERE role_id = ? AND event_definition_id = ?",
                (role_id, event_definition_id),
            ).rowcount
        if changed == 0:
            return self.error_response("not_found", 404)
        return self.serialized_response({"role_id": role_id, "event_definition_id": event_definition_id})
