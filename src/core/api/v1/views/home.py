from __future__ import annotations

from flask import g, render_template

from config.extensions import get_services
from config.security import AuthenticatedView


class HomeView(AuthenticatedView):
    def get(self) -> str:
        services = get_services()
        pending_archives = services.archives.list_batches(pending_only=True, limit=10)
        storage_status = services.archives.storage_status()
        return render_template(
            "home.html",
            fcm_enabled=services.firebase_client.is_enabled,
            csrf_token=g.session.csrf_token,
            pending_archives=pending_archives,
            storage_status=storage_status,
        )
