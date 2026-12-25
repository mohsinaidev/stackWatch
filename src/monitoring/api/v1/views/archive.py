from __future__ import annotations

from typing import Any

from flask import jsonify, request

from config.extensions import get_services
from config.security import csrf_required
from src.core.api.v1.views.base import GenericAPIView
from src.monitoring.api.v1.serializers.archive import (
    ArchiveBatchSerializer,
    ArchiveStorageSerializer,
)


class ArchiveCollectionView(GenericAPIView):
    serializer_class = ArchiveBatchSerializer

    def get(self) -> Any:
        archives = get_services().archives
        environment = request.args.get("environment", "").strip().lower() or None
        review_status = request.args.get("review_status", "").strip().lower() or None
        pending_only = request.args.get("pending_only", "").strip().lower() in {"1", "true", "yes"}
        limit = min(200, max(1, request.args.get("limit", default=50, type=int)))

        batches = archives.list_batches(
            environment=environment,
            review_status=review_status,
            pending_only=pending_only,
            limit=limit,
        )
        storage = archives.storage_status()
        return jsonify(
            {
                "archives": ArchiveBatchSerializer(batches, many=True).data,
                "storage": ArchiveStorageSerializer(storage).data,
            }
        ), 200


class ArchiveItemView(GenericAPIView):
    serializer_class = ArchiveBatchSerializer

    def get(self, batch_id: int) -> Any:
        batch = get_services().archives.get_batch(batch_id)
        if batch is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(batch, envelope="archive")


class ArchiveRetryAIView(GenericAPIView):
    serializer_class = ArchiveBatchSerializer

    @csrf_required
    def post(self, batch_id: int) -> Any:
        updated = get_services().archives.retry_ai_review(batch_id)
        if updated is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(updated, envelope="archive")


class ArchiveConfirmDeleteView(GenericAPIView):
    serializer_class = ArchiveBatchSerializer

    @csrf_required
    def post(self, batch_id: int) -> Any:
        updated = get_services().archives.approve_deletion_without_ai(batch_id)
        if updated is None:
            return self.error_response("not_found", 404)
        return self.serialized_response(updated, envelope="archive")
