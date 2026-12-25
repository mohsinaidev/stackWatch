from __future__ import annotations

from collections.abc import Sequence

from flask import Blueprint, Flask

from src.accounts.urls import auth_urlpatterns, device_urlpatterns, user_urlpatterns
from src.core.urls import URLRule, home_urlpatterns, public_urlpatterns
from src.monitoring.urls import urlpatterns as monitoring_urlpatterns
from src.notifications.urls import urlpatterns as notifications_urlpatterns
from src.permissions.urls import urlpatterns as permissions_urlpatterns


def build_blueprint(
    name: str,
    urlpatterns: Sequence[URLRule],
    *,
    url_prefix: str | None = None,
) -> Blueprint:
    blueprint = Blueprint(name, __name__, url_prefix=url_prefix)
    for pattern in urlpatterns:
        blueprint.add_url_rule(
            pattern.rule,
            view_func=pattern.view_class.as_view(pattern.name),
            methods=list(pattern.methods),
        )
    return blueprint


def register_urls(app: Flask) -> None:
    app.register_blueprint(build_blueprint("public", public_urlpatterns))
    app.register_blueprint(build_blueprint("auth", auth_urlpatterns))
    app.register_blueprint(build_blueprint("home", home_urlpatterns))
    app.register_blueprint(build_blueprint("api_v1", device_urlpatterns, url_prefix="/api/v1"))
    app.register_blueprint(build_blueprint("api", device_urlpatterns, url_prefix="/api"))
    app.register_blueprint(build_blueprint("accounts_v1", user_urlpatterns, url_prefix="/api/v1/accounts"))
    app.register_blueprint(
        build_blueprint("monitoring_v1", monitoring_urlpatterns, url_prefix="/api/v1/monitoring")
    )
    app.register_blueprint(
        build_blueprint("permissions_v1", permissions_urlpatterns, url_prefix="/api/v1/permissions")
    )
    app.register_blueprint(
        build_blueprint("notifications_v1", notifications_urlpatterns, url_prefix="/api/v1/notifications")
    )
