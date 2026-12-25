from __future__ import annotations

from src.core.api.v1.serializers.base import BaseSerializer


class ArchiveBatchSerializer(BaseSerializer):
    fields = (
        "id",
        "batch_key",
        "environment",
        "period_start_utc",
        "period_end_utc",
        "services",
        "facts",
        "examples",
        "ai_review",
        "ai_provider",
        "ai_error_class",
        "ai_error_detail",
        "ai_attempts",
        "last_ai_attempt_at",
        "review_status",
        "hold_until_utc",
        "notification_sent_at",
        "approved_without_ai_at",
        "raw_deleted",
        "raw_deleted_at",
        "deleted_counts",
        "created_at",
        "updated_at",
    )


class ArchiveStorageSerializer(BaseSerializer):
    fields = (
        "state_bytes",
        "max_state_bytes",
        "retention_days",
        "storage_pressure",
        "raw_log_persistence_paused",
        "pending_confirmation_count",
        "total_archives",
    )
