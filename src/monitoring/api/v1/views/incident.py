from __future__ import annotations

from typing import Any

from flask import request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.views.base import GenericAPIView
from src.monitoring.api.v1.serializers.incident import (
    IncidentResolveSerializer,
    IncidentSerializer,
)


class IncidentCollectionView(GenericAPIView):
    serializer_class = IncidentSerializer

    def get(self) -> Any:
        db = get_services().db
        clauses: list[str] = []
        params: list[Any] = []

        status = request.args.get("status", "").strip().lower()
        if status:
            clauses.append("status = ?")
            params.append(status)

        environment = request.args.get("environment", "").strip().lower()
        if environment:
            clauses.append("environment = ?")
            params.append(environment)

        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = db.fetch_all(
            f"SELECT * FROM incidents {where_sql} ORDER BY last_seen_at DESC, id DESC LIMIT ?",
            tuple(params),
        )
        return self.serialized_response(rows, many=True, envelope="incidents")


class IncidentItemView(GenericAPIView):
    serializer_class = IncidentSerializer

    def get(self, incident_id: int) -> Any:
        db = get_services().db
        row = db.fetch_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        if row is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(row, envelope="incident")


class IncidentResolveView(GenericAPIView):
    serializer_class = IncidentResolveSerializer

    @csrf_required
    def post(self, incident_id: int) -> Any:
        rules = get_services().rules
        serializer = self.get_serializer(data=request.get_json(silent=True))
        serializer.is_valid(raise_exception=True)
        resolved = rules.resolve_incident(
            incident_id,
            summary=serializer.validated_data["summary"],
            notify_recovery=serializer.validated_data["notify_recovery"],
        )
        if resolved is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(resolved, envelope="incident")
