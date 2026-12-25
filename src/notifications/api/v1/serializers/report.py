from __future__ import annotations

import json
import re
from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer, SerializerValidationError

DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ReportRunSerializer(BaseSerializer):
    fields = (
        "id",
        "report_run_key",
        "report_date",
        "timezone",
        "period_start_utc",
        "period_end_utc",
        "subject",
        "summary",
        "status",
        "created_at",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        row = instance if isinstance(instance, dict) else {}
        summary_raw = row.get("summary_json")
        summary = (
            json.loads(summary_raw)
            if isinstance(summary_raw, str) and summary_raw
            else row.get("summary", {})
        )
        represented = super().to_representation(row)
        represented["summary"] = summary
        represented["inbox_delivery"] = "unconfirmed"
        if "delivery_attempts" in row:
            represented["delivery_attempts"] = row["delivery_attempts"]
        return represented


class ReportGenerateSerializer(ReportRunSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        raw_date = data.get("report_date")
        if raw_date is None or str(raw_date).strip() == "":
            return {"report_date": None}
        cleaned = str(raw_date).strip()
        if not DATE_ISO_RE.match(cleaned):
            raise SerializerValidationError({"report_date": "Use YYYY-MM-DD format."})
        return {"report_date": cleaned}


class ReportDeliveryResultSerializer(BaseSerializer):
    def to_representation(self, instance: Any) -> dict[str, Any]:
        result = instance if isinstance(instance, dict) else {}
        serialized: dict[str, Any] = {
            "ok": bool(result.get("ok", False)),
            "status": str(result.get("status", "failed")),
        }
        if "error" in result and result["error"] is not None:
            serialized["error"] = str(result["error"])
        for field in (
            "message_id",
            "smtp_code",
            "accepted_recipients",
            "refused_recipients",
            "inbox_delivery",
        ):
            if field in result:
                serialized[field] = result[field]
        return serialized
