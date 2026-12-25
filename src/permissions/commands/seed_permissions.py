from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from src.core.redactor import parse_utc_iso, to_utc_iso, utc_now
from src.monitoring.choices import EventName
from src.monitoring.models import EventDefinition, RoleEvent
from src.permissions.models import Role

if TYPE_CHECKING:
    from src.storage.db import Database

ALL_EVENT_NAMES: frozenset[str] = frozenset(event.value for event in EventName)

USER_EVENT_NAMES: frozenset[str] = frozenset(
    {
        EventName.HTTP_OUTAGE.value,
        EventName.HTTP_RECOVERY.value,
        EventName.CONTAINER_OOM.value,
        EventName.CONTAINER_UNHEALTHY.value,
        EventName.CONTAINER_CRASH.value,
        EventName.CONTAINER_RESTART.value,
        EventName.DEPLOYMENT_DETECTED.value,
        EventName.APPLICATION_EXCEPTION.value,
        EventName.HTTP_5XX_SPIKE.value,
        EventName.DISK_HIGH.value,
        EventName.MEMORY_HIGH.value,
        EventName.MONITOR_HEALTH_DEGRADED.value,
    }
)

ROLE_EVENT_NAMES: dict[str, frozenset[str]] = {
    Role.ADMIN: ALL_EVENT_NAMES,
    Role.USER: USER_EVENT_NAMES,
}

DEFAULT_EVENT_SPECS: tuple[tuple[EventName, str], ...] = (
    (EventName.HTTP_OUTAGE, "HTTP health probe failed"),
    (EventName.HTTP_RECOVERY, "HTTP health probe recovered"),
    (EventName.CONTAINER_OOM, "Container killed by OOM"),
    (EventName.CONTAINER_UNHEALTHY, "Container healthcheck failed"),
    (EventName.CONTAINER_CRASH, "Container exited unexpectedly"),
    (EventName.CONTAINER_RESTART, "Container restarted"),
    (EventName.DEPLOYMENT_DETECTED, "New container image deployed"),
    (EventName.SENSITIVE_PATH_PROBE, "Probe against sensitive endpoint"),
    (EventName.APPLICATION_EXCEPTION, "Unhandled exception or traceback"),
    (EventName.HTTP_5XX_SPIKE, "HTTP 5xx error threshold exceeded"),
    (EventName.HTTP_404_SPIKE, "HTTP 404 threshold exceeded"),
    (EventName.AUTH_FAILURE_SPIKE, "Authentication failure threshold exceeded"),
    (EventName.DISK_HIGH, "Root disk usage exceeded threshold"),
    (EventName.MEMORY_HIGH, "Host memory usage exceeded threshold"),
    (EventName.MONITOR_HEALTH_DEGRADED, "Collector or SSH check failed"),
)


@dataclass(frozen=True)
class SeedPermissionsResult:
    events: dict[str, EventDefinition]
    role_events: tuple[RoleEvent, ...]
    created_events: int
    created_role_events: int


def seed_permissions(
    db: Database,
    *,
    clock: Callable[[], datetime] = utc_now,
) -> SeedPermissionsResult:
    """Idempotently seed all EventDefinitions and default RoleEvent permission grants."""
    now = clock()
    now_iso = to_utc_iso(now)
    created_events = 0
    created_role_events = 0

    with db.transaction() as connection:
        for event_name, description in DEFAULT_EVENT_SPECS:
            event_def = EventDefinition(
                name=event_name.value,
                description=description,
                created_at=now,
                updated_at=now,
            )
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO event_definitions(id, name, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (str(event_def.id), event_def.name, event_def.description, now_iso, now_iso),
            )
            created_events += cursor.rowcount

        persisted_roles = {
            str(row["name"]): str(row["id"])
            for row in connection.execute("SELECT id, name FROM roles").fetchall()
        }
        persisted_event_rows = connection.execute(
            "SELECT id, name, description, created_at, updated_at FROM event_definitions ORDER BY name"
        ).fetchall()
        persisted_events = {str(row["name"]): str(row["id"]) for row in persisted_event_rows}

        for role_name, event_names in ROLE_EVENT_NAMES.items():
            role_id = persisted_roles.get(role_name)
            if role_id is None:
                continue
            for event_name_str in sorted(event_names):
                event_id = persisted_events.get(event_name_str)
                if event_id is None:
                    continue
                link = RoleEvent(
                    role_id=UUID(role_id),
                    event_definition_id=UUID(event_id),
                    created_at=now,
                    updated_at=now,
                )
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO role_events(
                        id, role_id, event_definition_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (str(link.id), role_id, event_id, now_iso, now_iso),
                )
                created_role_events += cursor.rowcount

        persisted_link_rows = connection.execute(
            "SELECT id, role_id, event_definition_id, created_at, updated_at FROM role_events ORDER BY id"
        ).fetchall()

    events = {
        str(row["name"]): EventDefinition(
            id=UUID(str(row["id"])),
            name=str(row["name"]),
            description=str(row["description"]),
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )
        for row in persisted_event_rows
    }
    role_events = tuple(
        RoleEvent(
            id=UUID(str(row["id"])),
            role_id=UUID(str(row["role_id"])),
            event_definition_id=UUID(str(row["event_definition_id"])),
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )
        for row in persisted_link_rows
    )
    return SeedPermissionsResult(
        events=events,
        role_events=role_events,
        created_events=created_events,
        created_role_events=created_role_events,
    )


def main(argv: list[str] | None = None) -> int:
    from config.settings import load_settings
    from src.core.seed import seed_roles
    from src.storage.db import Database

    parser = argparse.ArgumentParser(
        prog="seed-permissions",
        description="Seed all stackWatch event definitions and role-event permissions into SQLite.",
    )
    parser.add_argument("--env-file", default=".env", help="Path to .env file (default: .env)")
    parser.add_argument(
        "--sqlite-path",
        default="",
        help="Optional SQLite database path override (defaults to SQLITE_PATH from settings)",
    )
    args = parser.parse_args(argv)

    env_path = Path(args.env_file) if args.env_file else None
    settings = load_settings(env_file=env_path if env_path and env_path.is_file() else None)
    sqlite_path = Path(args.sqlite_path).resolve() if args.sqlite_path else settings.sqlite_path

    db = Database(sqlite_path)
    seed_roles(db)
    result = seed_permissions(db)
    print(
        f"Permissions seeded in {sqlite_path}: "
        f"{len(result.events)} event definitions ({result.created_events} new), "
        f"{len(result.role_events)} role-event grants ({result.created_role_events} new)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
