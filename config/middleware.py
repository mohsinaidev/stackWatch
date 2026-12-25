from __future__ import annotations

from flask import Flask, Response, abort, g, request

from config.extensions import get_services
from config.security import SESSION_COOKIE_NAME
from src.accounts.services.enrollment import is_loopback_peer

DEFAULT_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://www.gstatic.com; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self' https://fcmregistrations.googleapis.com https://firebaseinstallations.googleapis.com; "
    "img-src 'self' data:; "
    "frame-ancestors 'none';"
)


class SecurityMiddleware:
    def __init__(
        self,
        app: Flask | None = None,
        *,
        content_security_policy: str = DEFAULT_CONTENT_SECURITY_POLICY,
    ) -> None:
        self.content_security_policy = content_security_policy
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        app.before_request(self.load_request_context)
        app.after_request(self.apply_security_headers)

    def load_request_context(self) -> None:
        services = get_services()
        settings = services.settings
        if not settings.is_trusted_host(request.host):
            abort(400)
        enrollment = services.devices.enrollment
        if enrollment is not None and enrollment.closed and not is_loopback_peer(request.remote_addr):
            abort(403, description="Enrollment is closed. Open stackWatch on the monitoring laptop.")
        origin = request.headers.get("Origin")
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and origin
            and not settings.is_trusted_origin(origin)
        ):
            abort(403)
        g.session = services.auth.validate_session(request.cookies.get(SESSION_COOKIE_NAME))
        g.settings = settings

    def apply_security_headers(self, response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Content-Security-Policy", self.content_security_policy)
        return response
