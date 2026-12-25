from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from src.core.redactor import utc_now


class LoginThrottle:
    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = utc_now,
        max_failures_per_window: int = 5,
        window_seconds: int = 300,
    ) -> None:
        self.clock = clock
        self.max_failures_per_window = max_failures_per_window
        self.window_seconds = window_seconds
        self._failures: dict[str, list[datetime]] = {}
        self._lock = threading.Lock()

    def is_throttled(self, client_key: str) -> bool:
        cutoff = self.clock() - timedelta(seconds=self.window_seconds)
        with self._lock:
            recent = [
                attempt_timestamp
                for attempt_timestamp in self._failures.get(client_key, [])
                if attempt_timestamp >= cutoff
            ]
            if recent:
                self._failures[client_key] = recent
            else:
                self._failures.pop(client_key, None)
            return len(recent) >= self.max_failures_per_window

    def record_failure(self, client_key: str, timestamp: datetime | None = None) -> None:
        now = timestamp or self.clock()
        with self._lock:
            self._failures.setdefault(client_key, []).append(now)

    def clear(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)
