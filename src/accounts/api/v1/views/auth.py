from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Response, g, make_response, redirect, render_template, request, url_for

from config.extensions import get_services
from config.security import AuthenticatedView, SessionCookieHelper, csrf_required
from src.accounts.api.v1.serializers.auth import LoginSerializer
from src.core.api.v1.views.base import GenericView


class LoginView(GenericView):
    serializer_class = LoginSerializer

    def get(self) -> Any:
        if g.session is not None:
            return redirect(url_for("home.index"))
        return self._render_login()

    def post(self) -> Any:
        services = get_services()
        settings = services.settings
        serializer = self.get_serializer(data=dict(request.form))
        serializer.is_valid(raise_exception=True)
        credentials = serializer.validated_data
        client_key = request.remote_addr or "local"

        is_authenticated, signed_cookie, _record, message = services.auth.authenticate(
            credentials["username"],
            credentials["password"],
            client_key=client_key,
        )
        if is_authenticated and signed_cookie:
            response = make_response(redirect(url_for("home.index")))
            return SessionCookieHelper.set_cookie(
                response,
                signed_cookie,
                max_age=settings.session_ttl_seconds,
                secure=settings.app_origin.startswith("https://"),
            )
        return self._render_login(error=message)

    @staticmethod
    def _render_login(*, error: str | None = None) -> str:
        settings = get_services().settings
        has_public_ca = bool(settings.public_ca_cert_file and Path(settings.public_ca_cert_file).is_file())
        return render_template("login.html", error=error, has_public_ca=has_public_ca)


class LogoutView(AuthenticatedView):
    @csrf_required
    def post(self) -> Response:
        response = make_response(redirect(url_for("auth.login")))
        return SessionCookieHelper.clear_cookie(response)
