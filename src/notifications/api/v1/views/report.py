from __future__ import annotations

from typing import Any

from flask import jsonify, request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.serializers.base import SerializerValidationError
from src.core.api.v1.views.base import GenericAPIView
from src.notifications.api.v1.serializers.report import (
    ReportDeliveryResultSerializer,
    ReportGenerateSerializer,
    ReportRunSerializer,
)


class ReportCollectionView(GenericAPIView):
    serializer_class = ReportGenerateSerializer

    def get(self) -> Any:
        db = get_services().db
        limit = min(100, max(1, request.args.get("limit", default=30, type=int)))
        rows = db.fetch_all("SELECT * FROM report_runs ORDER BY report_date DESC, id DESC LIMIT ?", (limit,))
        return self.serialized_response(rows, many=True, envelope="reports")

    @csrf_required
    def post(self) -> Any:
        reports = get_services().reports
        serializer = self.get_serializer(data=request.get_json(silent=True))
        try:
            serializer.is_valid(raise_exception=True)
        except SerializerValidationError as exc:
            return self.error_response("validation_error", 400, details=exc.errors)

        report_run = reports.generate_daily_report(serializer.validated_data["report_date"])
        return self.serialized_response(report_run, envelope="report", status_code=201)


class ReportItemView(GenericAPIView):
    serializer_class = ReportRunSerializer

    def get(self, report_id: int) -> Any:
        services = get_services()
        row = services.db.fetch_one("SELECT * FROM report_runs WHERE id = ?", (report_id,))
        if row is None:
            return self.error_response("not_found", 404)
        row["delivery_attempts"] = services.reports.delivery_history(report_id)
        return self.serialized_response(row, envelope="report")


class ReportDeliverView(GenericAPIView):
    serializer_class = ReportDeliveryResultSerializer

    @csrf_required
    def post(self, report_id: int) -> Any:
        reports = get_services().reports
        result = reports.deliver_report(report_id)
        if result.get("status") == "not_found":
            return self.error_response("not_found", 404)
        serialized = self.get_serializer(result).data
        return jsonify(serialized), (200 if serialized["ok"] else 400)
