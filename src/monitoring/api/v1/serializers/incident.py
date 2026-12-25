from __future__ import annotations

import json
from typing import Any

from src.core.api.v1.serializers.base import BaseSerializer


class IncidentSerializer(BaseSerializer):
    fields = (
        "id",
        "environment",
        "service",
        "category",
        "severity",
        "fingerprint",
        "title",
        "status",
        "occurrence_count",
        "first_seen_at",
        "last_seen_at",
        "acknowledged_at",
        "resolved_at",
        "last_notified_at",
        "rule_version",
        "evidence",
        "source_refs",
    )

    def to_representation(self, instance: Any) -> dict[str, Any]:
        row = instance if isinstance(instance, dict) else {}
        evidence_raw = row.get("evidence_json")
        source_refs_raw = row.get("source_refs_json")
        evidence = (
            json.loads(evidence_raw)
            if isinstance(evidence_raw, str) and evidence_raw
            else row.get("evidence", {})
        )
        source_refs = (
            json.loads(source_refs_raw)
            if isinstance(source_refs_raw, str) and source_refs_raw
            else row.get("source_refs", [])
        )
        represented = super().to_representation(row)
        represented["evidence"] = evidence
        represented["source_refs"] = source_refs
        return represented


class IncidentResolveSerializer(IncidentSerializer):
    def validate(self, data: dict[str, Any]) -> dict[str, Any]:
        summary = str(data.get("summary") or "Marked resolved.").strip()[:300]
        return {
            "summary": summary or "Marked resolved.",
            "notify_recovery": bool(data.get("notify_recovery", False)),
        }
