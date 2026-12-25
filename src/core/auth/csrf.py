from __future__ import annotations

import hmac
import secrets

from src.core.auth.session import SessionRecord


class CSRFProtector:
    def __init__(self, token_bytes: int = 24) -> None:
        self.token_bytes = token_bytes

    def generate_token(self) -> str:
        return secrets.token_urlsafe(self.token_bytes)

    @staticmethod
    def verify(session: SessionRecord, submitted_token: str | None) -> bool:
        if not submitted_token:
            return False
        return hmac.compare_digest(session.csrf_token, submitted_token)
