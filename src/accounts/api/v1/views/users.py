from __future__ import annotations

import sqlite3
from typing import Any
from uuid import uuid4

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.accounts.api.v1.serializers.users import (
    UserDeletionSerializer,
    UserWriteSerializer,
)
from src.core.api.v1.serializers.base import SerializerValidationError
from src.core.api.v1.views.base import GenericAPIView
from src.core.redactor import to_utc_iso, utc_now


class UserCollectionView(GenericAPIView):
    serializer_class = UserWriteSerializer

    def get(self) -> Any:
        db = get_services().db
        rows = db.fetch_all("SELECT * FROM users ORDER BY created_at DESC")
        return self.serialized_response(rows, many=True, envelope="users")

    @csrf_required
    def post(self) -> Any:
        db = get_services().db
        serializer = self.get_serializer(data=request.get_json(silent=True))
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        validated = serializer.validated_data
        role_id = validated["role_id"]
        if role_id is not None:
            role = db.fetch_one("SELECT id FROM roles WHERE id = ?", (role_id,))
            if role is None:
                return self.error_response("role_not_found", 400)

        user_id = str(uuid4())
        now_iso = to_utc_iso(utc_now())
        try:
            db.execute(
                """
                INSERT INTO users(
                    id, username, email, password_hash, role_id, is_active,
                    last_login_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    user_id,
                    validated["username"],
                    validated["email"],
                    validated["password_hash"],
                    role_id,
                    1 if validated["is_active"] else 0,
                    now_iso,
                    now_iso,
                ),
            )
        except sqlite3.IntegrityError:
            return self.error_response("user_already_exists", 409)

        created = db.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
        return self.serialized_response(created, envelope="user", status_code=201)


class UserItemView(GenericAPIView):
    serializer_class = UserWriteSerializer

    def get(self, user_id: str) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if row is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(row, envelope="user")

    @csrf_required
    def patch(self, user_id: str) -> Any:
        db = get_services().db
        existing = db.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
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
        if "role_id" in validated and validated["role_id"] is not None:
            role = db.fetch_one("SELECT id FROM roles WHERE id = ?", (validated["role_id"],))
            if role is None:
                return self.error_response("role_not_found", 400)

        now_iso = to_utc_iso(utc_now())
        try:
            db.execute(
                """
                UPDATE users
                SET username = ?, email = ?, password_hash = ?, role_id = ?, is_active = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    validated.get("username", existing["username"]),
                    validated.get("email", existing["email"]),
                    validated.get("password_hash", existing["password_hash"]),
                    validated["role_id"] if "role_id" in validated else existing["role_id"],
                    1 if validated.get("is_active", bool(existing["is_active"])) else 0,
                    now_iso,
                    user_id,
                ),
            )
        except sqlite3.IntegrityError:
            return self.error_response("user_already_exists", 409)

        updated = db.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
        return self.serialized_response(updated, envelope="user")

    @csrf_required
    def delete(self, user_id: str) -> Any:
        db = get_services().db
        with db.transaction() as connection:
            changed = connection.execute("DELETE FROM users WHERE id = ?", (user_id,)).rowcount
        if changed == 0:
            return self.error_response("not_found", 404)
        return self.serialized_response(user_id, serializer_class=UserDeletionSerializer)
