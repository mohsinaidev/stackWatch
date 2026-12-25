from __future__ import annotations

import re

from src.core.redactor import redact_text

SERVICE_DISPLAY_NAMES = {
    "django": "backend",
    "celery": "worker",
    "celery_email": "email worker",
    "celery_devices": "device worker",
    "celery_beat": "scheduler",
    "redis": "redis",
}

LOG_TIMESTAMP_RE = re.compile(
    r"(?<!\w)(?:"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\d{1,2}/[a-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?"
    r")(?!\w)",
    re.IGNORECASE,
)
LOG_TIME_PREFIX_RE = re.compile(
    r"(?m)^(\s*\[?)\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:\s*[ap]\.?m\.?)?(?!\w)",
    re.IGNORECASE,
)


def clean_notification_text(text: str, *, max_chars: int = 170) -> str:
    # Keep timestamps in stored evidence; omit log timestamps from the phone preview.
    cleaned, _ = redact_text(text)
    cleaned = LOG_TIMESTAMP_RE.sub("", cleaned)
    cleaned = LOG_TIME_PREFIX_RE.sub(r"\1", cleaned)
    cleaned = re.sub(r"\[\s*\]", "", cleaned)
    cleaned = re.sub(r"\[\s*:\s*", "[", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = re.sub(r"^[|:\-\s]+", "", cleaned)
    return redact_text(cleaned, max_chars=max_chars)[0]


def service_display_name(service: str) -> str:
    if service.startswith("logs:"):
        return f"{service_display_name(service.removeprefix('logs:'))} logs"
    return SERVICE_DISPLAY_NAMES.get(service, service)


def append_container_id(text: str, container_id: str) -> str:
    # Keep the human explanation first and reserve space for a small Docker identifier.
    if not re.fullmatch(r"[a-fA-F0-9]{12,64}", container_id):
        return text
    suffix = f" Container: {container_id[:12].lower()}"
    return f"{text[: 240 - len(suffix)].rstrip()}{suffix}"


def format_service_text(text: str, service: str) -> str:
    # Change generated labels only; callers keep raw log evidence unchanged.
    if not service:
        return text
    return re.sub(
        rf"(?<![\w.-]){re.escape(service)}(?![\w.-])",
        lambda _: service_display_name(service),
        text,
    )


def format_notification_title(environment: str, title: str, *, service: str = "") -> str:
    label = "stage" if environment.lower() == "staging" else environment.lower()
    # Existing incidents may still carry the environment in their saved title.
    title = re.sub(rf"^{re.escape(environment)}\s+", "", title, flags=re.IGNORECASE)
    title = re.sub(rf"\s+on\s+{re.escape(environment)}$", "", title, flags=re.IGNORECASE)
    title = format_service_text(title, service)
    return f"[{label}] {clean_notification_text(title, max_chars=200)}"
