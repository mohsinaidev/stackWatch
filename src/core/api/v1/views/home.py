from __future__ import annotations

from flask import g, render_template

from config.extensions import get_services
from config.security import AuthenticatedView


class HomeView(AuthenticatedView):
    def get(self) -> str:
        firebase_client = get_services().firebase_client
        return render_template(
            "home.html",
            fcm_enabled=firebase_client.is_enabled,
            csrf_token=g.session.csrf_token,
        )
