from __future__ import annotations

import hmac
from collections.abc import Callable
from datetime import datetime

from config.settings import Settings
from src.core.auth.csrf import CSRFProtector
from src.core.auth.password import PasswordHasher
from src.core.auth.session import SessionRecord, SessionSigner
from src.core.auth.throttle import LoginThrottle
from src.core.redactor import utc_now


class AuthManager:
    def __init__(
        self,
        settings: Settings,
        clock: Callable[[], datetime] = utc_now,
        max_failures_per_window: int = 5,
        window_seconds: int = 300,
        *,
        hasher: PasswordHasher | None = None,
        throttle: LoginThrottle | None = None,
        signer: SessionSigner | None = None,
        csrf: CSRFProtector | None = None,
        version_provider: Callable[[], str] | None = None,
    ) -> None:
        self.settings = settings
        self.clock = clock
        self.hasher = hasher or PasswordHasher()
        self.throttle = throttle or LoginThrottle(
            clock=clock,
            max_failures_per_window=max_failures_per_window,
            window_seconds=window_seconds,
        )
        self.signer = signer or SessionSigner(
            secret=settings.session_secret,
            expected_username=settings.admin_username,
            expected_version=settings.auth_config_version,
            ttl_seconds=settings.session_ttl_seconds,
            clock=clock,
        )
        self.csrf = csrf or CSRFProtector()
        self._version_provider = version_provider

    def _current_signer(self) -> SessionSigner:
        if self._version_provider is None:
            return self.signer
        return SessionSigner(
            secret=self.settings.session_secret,
            expected_username=self.settings.admin_username,
            expected_version=self._version_provider(),
            ttl_seconds=self.settings.session_ttl_seconds,
            clock=self.clock,
        )

    def is_throttled(self, client_key: str) -> bool:
        return self.throttle.is_throttled(client_key)

    def authenticate(
        self,
        username: str,
        password: str,
        client_key: str = "default",
    ) -> tuple[bool, str | None, SessionRecord | None, str]:
        if self.throttle.is_throttled(client_key):
            return False, None, None, "Too many failed login attempts. Try again later."

        now = self.clock()
        username_matches = hmac.compare_digest(username.strip(), self.settings.admin_username)
        password_matches = self.hasher.verify(password, self.settings.admin_password_hash)

        if not (username_matches and password_matches):
            self.throttle.record_failure(client_key, timestamp=now)
            return False, None, None, "Invalid username or password."

        self.throttle.clear(client_key)
        signer = self._current_signer()
        record = signer.create_record(
            username=self.settings.admin_username,
            csrf_token=self.csrf.generate_token(),
            now=now,
        )
        return True, signer.sign(record), record, "Authenticated."

    def validate_session(self, signed_cookie: str | None) -> SessionRecord | None:
        return self._current_signer().validate(signed_cookie)

    @staticmethod
    def verify_csrf(session: SessionRecord, submitted_token: str | None) -> bool:
        return CSRFProtector.verify(session, submitted_token)
