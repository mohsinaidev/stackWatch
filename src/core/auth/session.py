from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from src.core.redactor import utc_now


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode((raw + padding).encode("ascii"))


@dataclass(frozen=True)
class SessionRecord:
    username: str
    csrf_token: str
    auth_config_version: str
    expires_at: int


class SessionSigner:
    def __init__(
        self,
        *,
        secret: str,
        expected_username: str,
        expected_version: str,
        ttl_seconds: int,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._secret = secret
        self._expected_username = expected_username
        self._expected_version = expected_version
        self._ttl_seconds = ttl_seconds
        self.clock = clock

    def create_record(self, username: str, csrf_token: str, now: datetime | None = None) -> SessionRecord:
        current = now or self.clock()
        expires_at = int((current + timedelta(seconds=self._ttl_seconds)).timestamp())
        return SessionRecord(
            username=username,
            csrf_token=csrf_token,
            auth_config_version=self._expected_version,
            expires_at=expires_at,
        )

    def sign(self, record: SessionRecord) -> str:
        payload = json.dumps(
            {
                "u": record.username,
                "v": record.auth_config_version,
                "c": record.csrf_token,
                "exp": record.expires_at,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        payload_base64 = _b64url_encode(payload)
        return f"{payload_base64}.{self._compute_signature(payload_base64)}"

    def validate(self, signed_cookie: str | None) -> SessionRecord | None:
        if not signed_cookie or "." not in signed_cookie:
            return None
        payload_base64, signature_base64 = signed_cookie.rsplit(".", 1)
        expected_signature = self._compute_signature(payload_base64)
        if not hmac.compare_digest(signature_base64, expected_signature):
            return None
        try:
            data = json.loads(_b64url_decode(payload_base64).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        username = str(data.get("u", ""))
        version = str(data.get("v", ""))
        csrf_token = str(data.get("c", ""))
        expires_at = data.get("exp")
        if not isinstance(expires_at, int) or not csrf_token:
            return None
        if not hmac.compare_digest(username, self._expected_username):
            return None
        if not hmac.compare_digest(version, self._expected_version):
            return None
        if expires_at <= int(self.clock().timestamp()):
            return None
        return SessionRecord(
            username=username,
            csrf_token=csrf_token,
            auth_config_version=version,
            expires_at=expires_at,
        )

    def _compute_signature(self, payload_base64: str) -> str:
        digest = hmac.new(
            self._secret.encode("utf-8"),
            payload_base64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return _b64url_encode(digest)
