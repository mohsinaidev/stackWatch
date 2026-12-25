from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from config.settings import Settings
from src.storage.db import Database


def is_loopback_peer(address: str | None) -> bool:
    try:
        peer = ipaddress.ip_address(address or "")
    except ValueError:
        return False
    if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped is not None:
        return peer.ipv4_mapped.is_loopback
    return peer.is_loopback


class EnrollmentClosedError(ValueError):
    pass


class EnrollmentPolicy:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        with db.transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS enrollment_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    closed INTEGER NOT NULL DEFAULT 0,
                    session_generation INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            active = connection.execute(
                "SELECT COUNT(*) FROM devices WHERE status = 'active' AND revoked_at IS NULL"
            ).fetchone()[0]
            connection.execute(
                "INSERT OR IGNORE INTO enrollment_policy(id, closed) VALUES (1, ?)",
                (int(active >= settings.max_devices),),
            )
            if active >= settings.max_devices:
                connection.execute(
                    "UPDATE enrollment_policy SET closed = 1, session_generation = session_generation + 1 "
                    "WHERE id = 1 AND closed = 0"
                )

    @property
    def closed(self) -> bool:
        row = self.db.fetch_one("SELECT closed FROM enrollment_policy WHERE id = 1")
        return row is None or bool(row["closed"])

    def session_version(self) -> str:
        row = self.db.fetch_one("SELECT session_generation FROM enrollment_policy WHERE id = 1")
        if row is None:
            raise RuntimeError("Enrollment policy is missing.")
        return f"{self.settings.auth_config_version}:enrollment:{row['session_generation']}"

    @staticmethod
    def close_in_transaction(connection: sqlite3.Connection) -> None:
        connection.execute(
            "UPDATE enrollment_policy SET closed = 1, session_generation = session_generation + 1 WHERE id = 1"
        )

    def set_open(self, enabled: bool) -> None:
        with self.db.transaction() as connection:
            if enabled:
                active = connection.execute(
                    "SELECT COUNT(*) FROM devices WHERE status = 'active' AND revoked_at IS NULL"
                ).fetchone()[0]
                if active >= self.settings.max_devices:
                    raise EnrollmentClosedError("Revoke an existing device before reopening enrollment.")
            connection.execute(
                "UPDATE enrollment_policy SET closed = ?, session_generation = session_generation + 1 WHERE id = 1",
                (int(not enabled),),
            )


def listener_bind(environment: Mapping[str, str]) -> str:
    host = environment.get("BIND_HOST", "0.0.0.0")
    port = environment.get("PORT", "8443")
    if environment.get("ENROLLMENT_AUTO_CLOSE", "false").strip().lower() not in {"true", "1", "yes", "on"}:
        return f"{host}:{port}"
    state = Path(environment.get("STATE_DIRECTORY", "./state")).resolve()
    database = Path(environment.get("SQLITE_PATH") or state / "stackwatch.sqlite3").resolve()
    if not database.exists():
        return f"{host}:{port}"
    connection = None
    try:
        connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=1)
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'enrollment_policy'"
        ).fetchone()
        if exists:
            row = connection.execute("SELECT closed FROM enrollment_policy WHERE id = 1").fetchone()
            closed = row is None or bool(row[0])
        else:
            closed = False
        if not closed:
            # Apply the cap on legacy databases and when configuration lowers the limit.
            active = connection.execute(
                "SELECT COUNT(*) FROM devices WHERE status = 'active' AND revoked_at IS NULL"
            ).fetchone()[0]
            closed = active >= int(environment.get("MAX_DEVICES", "1"))
    except (sqlite3.Error, ValueError):
        closed = True
    finally:
        if connection is not None:
            connection.close()
    return f"{'127.0.0.1' if closed else host}:{port}"
