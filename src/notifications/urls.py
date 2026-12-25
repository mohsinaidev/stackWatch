from __future__ import annotations

from src.core.urls import URLRule
from src.notifications.api.v1.views.delivery import (
    OutboxCollectionView,
    OutboxDispatchView,
    OutboxItemView,
)
from src.notifications.api.v1.views.notification import (
    NotificationCollectionView,
    NotificationItemView,
    NotificationReadView,
)
from src.notifications.api.v1.views.report import (
    ReportCollectionView,
    ReportDeliverView,
    ReportItemView,
)

urlpatterns: tuple[URLRule, ...] = (
    URLRule("/", NotificationCollectionView, "notification-list", ("GET", "POST")),
    URLRule("/outbox", OutboxCollectionView, "outbox-list", ("GET",)),
    URLRule("/outbox/<int:outbox_id>", OutboxItemView, "outbox-detail", ("GET",)),
    URLRule("/outbox/dispatch", OutboxDispatchView, "outbox-dispatch", ("POST",)),
    URLRule("/reports", ReportCollectionView, "report-list", ("GET", "POST")),
    URLRule("/reports/<int:report_id>", ReportItemView, "report-detail", ("GET",)),
    URLRule("/reports/<int:report_id>/deliver", ReportDeliverView, "report-deliver", ("POST",)),
    URLRule("/<string:notification_id>", NotificationItemView, "notification-detail", ("GET",)),
    URLRule("/<string:notification_id>/read", NotificationReadView, "notification-read", ("POST",)),
)
