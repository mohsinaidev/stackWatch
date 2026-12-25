from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.core.redactor import to_utc_iso

SCHEMA_SQL = """
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    role_id TEXT REFERENCES roles(id) ON DELETE SET NULL,
    is_active INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    label TEXT NOT NULL,
    platform TEXT NOT NULL,
    fcm_token_hash TEXT UNIQUE NOT NULL,
    fcm_token_value TEXT NOT NULL,
    environments_json TEXT NOT NULL,
    categories_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    subscription_expires_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS event_definitions (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_events (
    id TEXT PRIMARY KEY,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    event_definition_id TEXT NOT NULL REFERENCES event_definitions(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(role_id, event_definition_id)
);
CREATE INDEX IF NOT EXISTS idx_role_events_role ON role_events(role_id);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    event_definition_id TEXT NOT NULL REFERENCES event_definitions(id) ON DELETE CASCADE,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_events_env_time ON events(environment, created_at);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'push',
    read_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_user_time ON notifications(user_id, created_at);

CREATE TABLE IF NOT EXISTS collection_cursors (
    source_key TEXT PRIMARY KEY,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    cursor_value TEXT NOT NULL,
    container_id TEXT,
    updated_at TEXT NOT NULL,
    gap_detected INTEGER NOT NULL DEFAULT 0,
    gap_reason TEXT
);

CREATE TABLE IF NOT EXISTS availability_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    target_url TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    latency_ms INTEGER,
    error_class TEXT,
    local_network_ok INTEGER NOT NULL DEFAULT 1,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_avail_env_time ON availability_observations(environment, observed_at);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS docker_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    container_id TEXT,
    action TEXT NOT NULL,
    image_ref TEXT,
    exit_code INTEGER,
    oom_killed INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL,
    raw_excerpt TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_docker_env_time ON docker_events(environment, observed_at);

CREATE TABLE IF NOT EXISTS normalized_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    dedup_key TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_env_time ON normalized_events(environment, observed_at);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    acknowledged_at TEXT,
    resolved_at TEXT,
    last_notified_at TEXT,
    rule_version TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    source_refs_json TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_fp_status ON incidents(environment, service, category, fingerprint, status);

CREATE TABLE IF NOT EXISTS incident_timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_at TEXT NOT NULL,
    transition TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    image_digest TEXT,
    image_tag TEXT,
    commit_sha TEXT,
    ci_run_id TEXT,
    operator_identity TEXT,
    operator_confidence TEXT NOT NULL DEFAULT 'unknown',
    outcome TEXT NOT NULL,
    availability_impact TEXT,
    evidence_json TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_deploy_env_time ON deployments(environment, observed_at);

CREATE TABLE IF NOT EXISTS outbox_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT UNIQUE NOT NULL,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    environment TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    link_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS delivery_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    outbox_id INTEGER NOT NULL REFERENCES outbox_notifications(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    attempted_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    provider_message_id TEXT,
    error_detail TEXT
);

CREATE TABLE IF NOT EXISTS report_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_run_key TEXT UNIQUE NOT NULL,
    report_date TEXT NOT NULL,
    timezone TEXT NOT NULL,
    period_start_utc TEXT NOT NULL,
    period_end_utc TEXT NOT NULL,
    subject TEXT NOT NULL,
    html_body TEXT NOT NULL,
    text_body TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'generated',
    created_at TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS report_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_run_id INTEGER NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE,
    attempted_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    error_detail TEXT,
    message_id TEXT,
    smtp_code INTEGER,
    accepted_recipients INTEGER,
    refused_recipients INTEGER,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_report_attempts_run ON report_attempts(report_run_id, id);

CREATE TABLE IF NOT EXISTS worker_heartbeats (
    worker_name TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    last_heartbeat_at TEXT NOT NULL,
    last_success_at TEXT,
    status TEXT NOT NULL,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS llm_investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    tool_steps_used INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL,
    error_detail TEXT
);

CREATE TABLE IF NOT EXISTS archive_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_key TEXT UNIQUE NOT NULL,
    environment TEXT NOT NULL,
    period_start_utc TEXT NOT NULL,
    period_end_utc TEXT NOT NULL,
    services_json TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    examples_json TEXT NOT NULL,
    ai_review_json TEXT,
    ai_provider TEXT,
    ai_error_class TEXT,
    ai_error_detail TEXT,
    ai_attempts INTEGER NOT NULL DEFAULT 0,
    last_ai_attempt_at TEXT,
    review_status TEXT NOT NULL DEFAULT 'deterministic_only',
    hold_until_utc TEXT,
    notification_sent_at TEXT,
    approved_without_ai_at TEXT,
    raw_deleted_at TEXT,
    deleted_counts_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_archive_env_period
    ON archive_batches(environment, period_start_utc, period_end_utc);
CREATE INDEX IF NOT EXISTS idx_archive_review_status
    ON archive_batches(review_status, raw_deleted_at);
"""


class Database:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON;")
        connection.execute("PRAGMA busy_timeout = 5000;")
        return connection

    def init_schema(self) -> None:
        connection = self.connect()
        try:
            connection.executescript(SCHEMA_SQL)
            device_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(devices)").fetchall()
            }
            if "user_id" not in device_columns:
                connection.execute(
                    "ALTER TABLE devices ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE SET NULL"
                )
            attempt_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(report_attempts)").fetchall()
            }
            for name, kind in (
                ("message_id", "TEXT"),
                ("smtp_code", "INTEGER"),
                ("accepted_recipients", "INTEGER"),
                ("refused_recipients", "INTEGER"),
                ("completed_at", "TEXT"),
            ):
                if name not in attempt_columns:
                    connection.execute(f"ALTER TABLE report_attempts ADD COLUMN {name} {kind}")
        finally:
            connection.close()
        self.seed_catalog()
        with suppress(OSError):
            os.chmod(self.path, 0o600)

    def seed_catalog(self) -> None:
        from src.core.seed import seed_roles
        from src.permissions.commands.seed_permissions import seed_permissions

        seed_roles(self)
        seed_permissions(self)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE;")
            yield connection
            connection.execute("COMMIT;")
        except Exception:
            connection.execute("ROLLBACK;")
            raise
        finally:
            connection.close()

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        connection = self.connect()
        try:
            rows = connection.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        connection = self.connect()
        try:
            row = connection.execute(sql, params).fetchone()
            return dict(row) if row is not None else None
        finally:
            connection.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.transaction() as connection:
            cursor = connection.execute(sql, params)
            return cursor.lastrowid or 0

    def table_names(self) -> list[str]:
        rows = self.fetch_all("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        return [row["name"] for row in rows]

    def state_bytes(self) -> int:
        total = 0
        for candidate in (
            self.path,
            Path(f"{self.path}-wal"),
            Path(f"{self.path}-shm"),
        ):
            with suppress(OSError):
                if candidate.is_file():
                    total += candidate.stat().st_size
        return total

    def reclaim_space(self, pages: int = 64) -> None:
        connection = self.connect()
        try:
            row = connection.execute("PRAGMA auto_vacuum;").fetchone()
            if row is not None and int(row[0]) == 2:
                connection.execute(f"PRAGMA incremental_vacuum({max(1, int(pages))});")
        finally:
            connection.close()

    def delete_raw_period(
        self,
        environment: str,
        period_start_utc: str,
        period_end_utc: str,
    ) -> dict[str, int]:
        with self.transaction() as connection:
            deleted_availability = connection.execute(
                """
                DELETE FROM availability_observations
                WHERE environment = ? AND observed_at >= ? AND observed_at < ?
                """,
                (environment, period_start_utc, period_end_utc),
            ).rowcount
            deleted_events = connection.execute(
                """
                DELETE FROM normalized_events
                WHERE environment = ? AND observed_at >= ? AND observed_at < ?
                """,
                (environment, period_start_utc, period_end_utc),
            ).rowcount
            deleted_docker_events = connection.execute(
                """
                DELETE FROM docker_events
                WHERE environment = ? AND observed_at >= ? AND observed_at < ?
                """,
                (environment, period_start_utc, period_end_utc),
            ).rowcount
            deleted_incidents = connection.execute(
                """
                DELETE FROM incidents
                WHERE environment = ? AND status = 'resolved'
                  AND resolved_at >= ? AND resolved_at < ?
                """,
                (environment, period_start_utc, period_end_utc),
            ).rowcount
        self.reclaim_space()
        return {
            "availability_observations": deleted_availability,
            "normalized_events": deleted_events,
            "docker_events": deleted_docker_events,
            "resolved_incidents": deleted_incidents,
        }

    def prune_retention(self, retention_days: int, now: datetime | None = None) -> dict[str, int]:
        reference_time = now or datetime.now(UTC)
        cutoff = to_utc_iso(reference_time - timedelta(days=retention_days))
        with self.transaction() as connection:
            deleted_availability = connection.execute(
                "DELETE FROM availability_observations WHERE observed_at < ?",
                (cutoff,),
            ).rowcount
            deleted_events = connection.execute(
                "DELETE FROM normalized_events WHERE observed_at < ?",
                (cutoff,),
            ).rowcount
            deleted_docker_events = connection.execute(
                "DELETE FROM docker_events WHERE observed_at < ?",
                (cutoff,),
            ).rowcount
            deleted_incidents = connection.execute(
                "DELETE FROM incidents WHERE status = 'resolved' AND resolved_at < ?",
                (cutoff,),
            ).rowcount
        return {
            "availability_observations": deleted_availability,
            "normalized_events": deleted_events,
            "docker_events": deleted_docker_events,
            "resolved_incidents": deleted_incidents,
        }


def json_dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)
