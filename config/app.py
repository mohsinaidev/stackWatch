from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask

from config.extensions import EXTENSION_KEY, build_services
from config.middleware import SecurityMiddleware
from config.security import SESSION_COOKIE_NAME
from config.settings import Settings, load_settings, validate_settings
from config.urls import register_urls
from src.core.redactor import utc_now
from src.notifications.services.smtp_submission import SMTPSubmission

__all__ = ["SESSION_COOKIE_NAME", "create_app"]


def create_app(
    settings: Settings | None = None,
    *,
    env_file: Path | None = None,
    clock: Callable[[], datetime] = utc_now,
    ssh_runner: Callable[..., dict[str, object]] | None = None,
    http_probe: Callable[..., Any] | None = None,
    fcm_transport: Any | None = None,
    smtp_sender: Callable[..., SMTPSubmission | None] | None = None,
    llm_provider_call: Callable[..., Any] | None = None,
    llm_cli_runner: Callable[..., tuple[int, str, str]] | None = None,
    archive_ai_provider_call: Callable[..., Any] | None = None,
    archive_ai_cli_runner: Callable[..., tuple[int, str, str]] | None = None,
    archive_ai_cli_resolver: Callable[..., list[tuple[str, str]]] | None = None,
) -> Flask:
    resolved_settings = settings or load_settings(env_file=env_file)
    validation = validate_settings(resolved_settings)
    if not validation.ok:
        raise RuntimeError("Invalid stackWatch configuration:\n- " + "\n- ".join(validation.errors))

    project_root = Path(__file__).resolve().parents[1]
    app = Flask(
        __name__,
        template_folder=str(project_root / "templates"),
        static_folder=str(project_root / "static"),
    )
    app.config["ASSETS_FOLDER"] = str(project_root / "assets")
    app.config["SECRET_KEY"] = resolved_settings.session_secret
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 256 KiB request cap

    app.extensions[EXTENSION_KEY] = build_services(
        resolved_settings,
        validation,
        clock=clock,
        ssh_runner=ssh_runner,
        http_probe=http_probe,
        fcm_transport=fcm_transport,
        smtp_sender=smtp_sender,
        llm_provider_call=llm_provider_call,
        llm_cli_runner=llm_cli_runner,
        archive_ai_provider_call=archive_ai_provider_call,
        archive_ai_cli_runner=archive_ai_cli_runner,
        archive_ai_cli_resolver=archive_ai_cli_resolver,
    )

    SecurityMiddleware().init_app(app)
    register_urls(app)
    return app
