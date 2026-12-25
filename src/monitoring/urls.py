from __future__ import annotations

from src.core.urls import URLRule
from src.monitoring.api.v1.views.archive import (
    ArchiveCollectionView,
    ArchiveConfirmDeleteView,
    ArchiveItemView,
    ArchiveRetryAIView,
)
from src.monitoring.api.v1.views.event import (
    EventCollectionView,
    EventDefinitionCollectionView,
    EventItemView,
)
from src.monitoring.api.v1.views.incident import (
    IncidentCollectionView,
    IncidentItemView,
    IncidentResolveView,
)
from src.monitoring.api.v1.views.uptime import (
    UptimeSummaryView,
    WorkerHeartbeatCollectionView,
)

urlpatterns: tuple[URLRule, ...] = (
    URLRule("/archives", ArchiveCollectionView, "archive-list", ("GET",)),
    URLRule("/archives/<int:batch_id>", ArchiveItemView, "archive-detail", ("GET",)),
    URLRule("/archives/<int:batch_id>/retry-ai", ArchiveRetryAIView, "archive-retry-ai", ("POST",)),
    URLRule(
        "/archives/<int:batch_id>/confirm-delete",
        ArchiveConfirmDeleteView,
        "archive-confirm-delete",
        ("POST",),
    ),
    URLRule("/event-definitions", EventDefinitionCollectionView, "event-definition-list", ("GET",)),
    URLRule("/events", EventCollectionView, "event-list", ("GET", "POST")),
    URLRule("/events/<string:event_id>", EventItemView, "event-detail", ("GET",)),
    URLRule("/incidents", IncidentCollectionView, "incident-list", ("GET",)),
    URLRule("/incidents/<int:incident_id>", IncidentItemView, "incident-detail", ("GET",)),
    URLRule(
        "/incidents/<int:incident_id>/resolve",
        IncidentResolveView,
        "incident-resolve",
        ("POST",),
    ),
    URLRule("/uptime", UptimeSummaryView, "uptime-summary", ("GET",)),
    URLRule("/heartbeats", WorkerHeartbeatCollectionView, "worker-heartbeat-list", ("GET",)),
)
