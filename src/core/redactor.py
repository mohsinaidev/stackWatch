from __future__ import annotations

import html
import re
from datetime import UTC, datetime

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s]+)(@)"),
        r"\1[REDACTED_SECRET]\3",
    ),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"session[_-]?secret|private[_-]?key|fcm[_-]?token|cookie|set-cookie|client[_-]?secret)"
            r"\s*[:=]\s*)(['\"]?)([^\s'\",;]{4,})\2"
        ),
        r"\1\2[REDACTED]\2",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
)


def utc_now() -> datetime:
    return datetime.now(UTC)


def to_utc_iso(timestamp: datetime | None = None) -> str:
    value = timestamp or utc_now()
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed_timestamp = datetime.fromisoformat(text)
    if parsed_timestamp.tzinfo is None:
        parsed_timestamp = parsed_timestamp.replace(tzinfo=UTC)
    return parsed_timestamp.astimezone(UTC)


def redact_text(text: str, max_chars: int = 4096) -> tuple[str, bool]:
    if not text:
        return "", False
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    for pattern, replacement in REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    truncated = False
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n...[TRUNCATED]"
        truncated = True
    return cleaned, truncated


def escape_html(text: str) -> str:
    return html.escape(text or "", quote=True)


def normalize_event(
    *,
    environment: str,
    service: str,
    source: str,
    event_type: str,
    message: str,
    observed_at: datetime | None = None,
    severity: str = "informational",
    metadata: dict[str, object] | None = None,
    max_chars: int = 2048,
) -> dict[str, object]:
    redacted_message, truncated = redact_text(message, max_chars=max_chars)
    safe_metadata: dict[str, object] = {}
    if metadata:
        for key, value in metadata.items():
            if isinstance(value, str):
                redacted_value, _ = redact_text(value, max_chars=512)
                safe_metadata[str(key)] = redacted_value
            elif isinstance(value, (int, float, bool)) or value is None:
                safe_metadata[str(key)] = value
            else:
                redacted_value, _ = redact_text(str(value), max_chars=512)
                safe_metadata[str(key)] = redacted_value
    if truncated:
        safe_metadata["truncated"] = True

    return {
        "environment": environment,
        "service": service,
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "observed_at": to_utc_iso(observed_at),
        "message": redacted_message,
        "metadata": safe_metadata,
    }
