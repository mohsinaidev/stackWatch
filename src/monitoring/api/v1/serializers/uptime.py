from __future__ import annotations

from src.core.api.v1.serializers.base import BaseSerializer


class UptimeSummarySerializer(BaseSerializer):
    fields = (
        "environment",
        "period_start_utc",
        "period_end_utc",
        "total_seconds",
        "coverage_pct",
        "observed_uptime_pct",
        "healthy_seconds",
        "unplanned_down_seconds",
        "maintenance_seconds",
        "local_network_uncertain_seconds",
        "unknown_seconds",
        "sampling_uncertainty_seconds",
        "outage_intervals",
        "observation_count",
    )


class WorkerHeartbeatSerializer(BaseSerializer):
    fields = (
        "worker_name",
        "pid",
        "last_heartbeat_at",
        "last_success_at",
        "status",
        "detail",
    )
