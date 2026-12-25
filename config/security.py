from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import Response, g, jsonify, redirect, request, url_for
from flask.views import MethodView

from config.extensions import get_services
from src.core.api.v1.serializers.base import ErrorSerializer
from src.core.auth import SessionRecord

SESSION_COOKIE_NAME = "sw_session"


class SessionCookieHelper:
    cookie_name: str = SESSION_COOKIE_NAME

    @classmethod
    def set_cookie(cls, response: Response, signed_cookie: str, *, max_age: int, secure: bool) -> Response:
        response.set_cookie(
            cls.cookie_name,
            signed_cookie,
            max_age=max_age,
            httponly=True,
            secure=secure,
            samesite="Lax",
        )
        return response

    @classmethod
    def clear_cookie(cls, response: Response) -> Response:
        response.delete_cookie(cls.cookie_name)
        return response


def extract_csrf_token() -> str | None:
    body = request.get_json(silent=True)
    json_token = body.get("csrf_token") if isinstance(body, dict) else None
    token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or json_token
    return str(token) if token is not None else None


def login_required(*, api: bool = False) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(view_function: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_function)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.session is None:
                if api:
                    return jsonify(ErrorSerializer("authentication_required").data), 401
                return redirect(url_for("auth.login"))
            return view_function(*args, **kwargs)

        return wrapped

    return decorator


def csrf_required(view_function: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view_function)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        session: SessionRecord | None = g.session
        if session is None:
            return jsonify(ErrorSerializer("authentication_required").data), 401
        services = get_services()
        if not services.auth.verify_csrf(session, extract_csrf_token()):
            return jsonify(ErrorSerializer("invalid_csrf_token").data), 403
        return view_function(*args, **kwargs)

    return wrapped


class AuthenticatedView(MethodView):
    decorators = [login_required()]


class AuthenticatedAPIView(MethodView):
    decorators = [login_required(api=True)]
