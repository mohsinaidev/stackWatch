from __future__ import annotations

from datetime import timedelta
from typing import Any

from flask import request

from config.extensions import get_services
from src.core.api.v1.views.base import GenericAPIView
from src.monitoring.api.v1.serializers.uptime import (
    UptimeSummarySerializer,
    WorkerHeartbeatSerializer,
)


class UptimeSummaryView(GenericAPIView):
    serializer_class = UptimeSummarySerializer

    def get(self) -> Any:
        services = get_services()
        hours = min(168, max(1, request.args.get("hours", default=24, type=int)))
        requested_env = request.args.get("environment", "").strip().lower()

        if requested_env:
            if requested_env not in services.settings.environments:
                return self.error_response("unknown_environment", 404)
            target_envs = [requested_env]
        else:
            target_envs = list(services.settings.environments.keys())

        period_end = services.availability.clock()
        period_start = period_end - timedelta(hours=hours)
        summaries = [
            services.availability.compute_uptime_summary(
                environment_name,
                period_start=period_start,
                period_end=period_end,
                expected_interval_seconds=services.settings.http_check_interval_seconds,
                confirm_threshold=services.settings.http_failure_confirm_threshold,
            )
            for environment_name in target_envs
        ]
        return self.serialized_response(summaries, many=True, envelope="uptime")


class WorkerHeartbeatCollectionView(GenericAPIView):
    serializer_class = WorkerHeartbeatSerializer

    def get(self) -> Any:
        db = get_services().db
        rows = db.fetch_all("SELECT * FROM worker_heartbeats ORDER BY worker_name ASC")
        return self.serialized_response(rows, many=True, envelope="heartbeats")
