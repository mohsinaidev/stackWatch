from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from src.accounts.models import User
from src.core.auth import hash_password
from src.core.redactor import parse_utc_iso, to_utc_iso, utc_now
from src.monitoring.models import EventDefinition, RoleEvent
from src.permissions.commands.seed_permissions import (
    ALL_EVENT_NAMES,
    DEFAULT_EVENT_SPECS,
    ROLE_EVENT_NAMES,
    USER_EVENT_NAMES,
)
from src.permissions.models import Role

if TYPE_CHECKING:
    from config.settings import Settings
    from src.storage.db import Database

DEFAULT_ROLE_SPECS: tuple[tuple[str, str], ...] = (
    (
        Role.ADMIN,
        "Full platform access including inviting users, managing roles, and all monitoring events",
    ),
    (
        Role.USER,
        "Standard user access to assigned monitoring events",
    ),
)


@dataclass(frozen=True)
class SeededCatalog:
    roles: dict[str, Role]
    events: dict[str, EventDefinition]
    role_events: tuple[RoleEvent, ...]


@dataclass(frozen=True)
class CoreSeedResult:
    roles: dict[str, Role]
    admin_user: User | None
    created_roles: int
    admin_created: bool


def _is_valid_scrypt_hash(value: str) -> bool:
    if not value or not value.startswith("scrypt$"):
        return False
    if "REPLACE_ME" in value:
        return False
    parts = value.split("$")
    return len(parts) == 6 and all(parts)


def build_seeded_catalog() -> SeededCatalog:
    events = {
        name.value: EventDefinition(name=name.value, description=description)
        for name, description in DEFAULT_EVENT_SPECS
    }

    roles = {name: Role(name=name, description=description) for name, description in DEFAULT_ROLE_SPECS}

    role_events: list[RoleEvent] = []
    for role in roles.values():
        for event_name in sorted(ROLE_EVENT_NAMES[role.name]):
            event_def = events[event_name]
            role_events.append(
                RoleEvent(
                    role_id=role.id,
                    event_definition_id=event_def.id,
                )
            )

    return SeededCatalog(roles=roles, events=events, role_events=tuple(role_events))


def seed_roles(
    db: Database,
    *,
    clock: Callable[[], datetime] = utc_now,
) -> tuple[dict[str, Role], int]:
    """Idempotently seed default platform roles (Admin, User) into SQLite."""
    now = clock()
    now_iso = to_utc_iso(now)
    created_roles = 0

    with db.transaction() as connection:
        for role_name, description in DEFAULT_ROLE_SPECS:
            role = Role(name=role_name, description=description, created_at=now, updated_at=now)
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO roles(id, name, description, is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (str(role.id), role.name, role.description, 1 if role.is_active else 0, now_iso, now_iso),
            )
            created_roles += cursor.rowcount

        rows = connection.execute(
            "SELECT id, name, description, is_active, created_at, updated_at FROM roles ORDER BY name"
        ).fetchall()

    roles = {
        str(row["name"]): Role(
            id=UUID(str(row["id"])),
            name=str(row["name"]),
            description=str(row["description"]),
            is_active=bool(row["is_active"]),
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )
        for row in rows
    }
    return roles, created_roles


def seed_superuser(
    db: Database,
    *,
    username: str,
    password_hash: str,
    email: str = "",
    is_active: bool | None = None,
    clock: Callable[[], datetime] = utc_now,
) -> tuple[User, bool]:
    """Ensure the Admin role exists and idempotently create or update the superuser account."""
    clean_username = username.strip()
    if not clean_username:
        raise ValueError("Superuser username must not be empty.")

    roles, _ = seed_roles(db, clock=clock)
    admin_role = roles[Role.ADMIN]
    clean_email = email.strip().lower() or f"{clean_username}@stackwatch.local"
    has_valid_hash = _is_valid_scrypt_hash(password_hash)
    resolved_active = has_valid_hash if is_active is None else is_active
    stored_hash = password_hash if has_valid_hash else ""
    now = clock()
    now_iso = to_utc_iso(now)

    with db.transaction() as connection:
        existing = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (clean_username,),
        ).fetchone()

        if existing is None:
            user = User(
                username=clean_username,
                email=clean_email,
                password_hash=stored_hash,
                role_id=admin_role.id,
                is_active=resolved_active,
                created_at=now,
                updated_at=now,
            )
            connection.execute(
                """
                INSERT INTO users(
                    id, username, email, password_hash, role_id, is_active,
                    last_login_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    str(user.id),
                    user.username,
                    user.email,
                    user.password_hash,
                    str(admin_role.id),
                    1 if user.is_active else 0,
                    now_iso,
                    now_iso,
                ),
            )
            return user, True

        next_email = email.strip().lower() if email.strip() else str(existing["email"])
        next_hash = stored_hash if stored_hash else str(existing["password_hash"])
        next_active = (
            resolved_active if has_valid_hash or is_active is not None else bool(existing["is_active"])
        )
        connection.execute(
            """
            UPDATE users
            SET email = ?, password_hash = ?, role_id = ?, is_active = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                next_email,
                next_hash,
                str(admin_role.id),
                1 if next_active else 0,
                now_iso,
                str(existing["id"]),
            ),
        )
        updated = connection.execute("SELECT * FROM users WHERE id = ?", (str(existing["id"]),)).fetchone()

    assert updated is not None
    return (
        User(
            id=UUID(str(updated["id"])),
            username=str(updated["username"]),
            email=str(updated["email"]),
            password_hash=str(updated["password_hash"]),
            role_id=UUID(str(updated["role_id"])) if updated["role_id"] else None,
            is_active=bool(updated["is_active"]),
            last_login_at=parse_utc_iso(str(updated["last_login_at"])) if updated["last_login_at"] else None,
            created_at=parse_utc_iso(str(updated["created_at"])),
            updated_at=parse_utc_iso(str(updated["updated_at"])),
        ),
        False,
    )


def seed_core(
    db: Database,
    settings: Settings,
    *,
    email: str = "",
    clock: Callable[[], datetime] = utc_now,
) -> CoreSeedResult:
    """Seed default roles and the configured .env admin superuser into SQLite."""
    roles, created_roles = seed_roles(db, clock=clock)
    username = settings.admin_username.strip()
    if not username:
        return CoreSeedResult(
            roles=roles,
            admin_user=None,
            created_roles=created_roles,
            admin_created=False,
        )

    resolved_email = email.strip() or (
        settings.report_to.strip() if "@" in settings.report_to else f"{username}@stackwatch.local"
    )
    admin_user, admin_created = seed_superuser(
        db,
        username=username,
        password_hash=settings.admin_password_hash,
        email=resolved_email,
        clock=clock,
    )
    return CoreSeedResult(
        roles=roles,
        admin_user=admin_user,
        created_roles=created_roles,
        admin_created=admin_created,
    )


def _upsert_env_values(env_path: Path, updates: dict[str, str]) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
    remaining = dict(updates)
    new_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                value = remaining.pop(key)
                formatted = f"'{value}'" if "$" in value else value
                new_lines.append(f"{key}={formatted}")
                continue
        new_lines.append(line)

    for key, value in remaining.items():
        formatted = f"'{value}'" if "$" in value else value
        new_lines.append(f"{key}={formatted}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def _cmd_seed(env_file: str, sqlite_path: str, email: str) -> int:
    from config.settings import load_settings
    from src.storage.db import Database

    env_path = Path(env_file) if env_file else None
    settings = load_settings(env_file=env_path if env_path and env_path.is_file() else None)
    resolved_db_path = Path(sqlite_path).resolve() if sqlite_path else settings.sqlite_path

    db = Database(resolved_db_path)
    result = seed_core(db, settings, email=email)
    admin_summary = (
        f"admin user '{result.admin_user.username}' "
        f"({'created' if result.admin_created else 'updated'}, "
        f"active={result.admin_user.is_active})"
        if result.admin_user is not None
        else "no admin user configured"
    )
    print(
        f"Core seed complete in {resolved_db_path}: "
        f"{len(result.roles)} roles ({result.created_roles} new), {admin_summary}."
    )
    return 0


def _cmd_create_superuser(
    *,
    env_file: str,
    sqlite_path: str,
    username: str,
    email: str,
    password: str,
    update_env: bool,
) -> int:
    from config.settings import load_settings
    from src.storage.db import Database

    env_path = Path(env_file) if env_file else Path(".env")
    settings = load_settings(env_file=env_path if env_path.is_file() else None)
    resolved_db_path = Path(sqlite_path).resolve() if sqlite_path else settings.sqlite_path

    default_username = settings.admin_username or "owner"
    resolved_username = username.strip()
    if not resolved_username:
        entered = input(f"Superuser username [{default_username}]: ").strip()
        resolved_username = entered or default_username

    default_email = f"{resolved_username}@stackwatch.local"
    resolved_email = email.strip()
    if not resolved_email:
        if password:
            resolved_email = default_email
        else:
            entered_email = input(f"Superuser email [{default_email}]: ").strip()
            resolved_email = entered_email or default_email

    resolved_password = password
    if not resolved_password:
        resolved_password = getpass.getpass("Superuser password (min 8 chars, hidden): ")
        confirm_password = getpass.getpass("Confirm password (hidden): ")
        if resolved_password != confirm_password:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1

    try:
        digest = hash_password(resolved_password)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    db = Database(resolved_db_path)
    user, created = seed_superuser(
        db,
        username=resolved_username,
        password_hash=digest,
        email=resolved_email,
        is_active=True,
    )

    if update_env:
        _upsert_env_values(
            env_path,
            {
                "ADMIN_USERNAME": user.username,
                "ADMIN_PASSWORD_HASH": digest,
            },
        )
        print(f"Updated {env_path} with ADMIN_USERNAME and ADMIN_PASSWORD_HASH.")

    action = "Created" if created else "Updated"
    print(f"{action} active Admin superuser '{user.username}' ({user.email}) in {resolved_db_path}.")
    if not update_env:
        print(f"ADMIN_USERNAME={user.username}")
        print(f"ADMIN_PASSWORD_HASH='{digest}'")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stackwatch-seed",
        description="Seed stackWatch roles and configure the Admin superuser.",
    )
    subparsers = parser.add_subparsers(dest="command")

    seed_parser = subparsers.add_parser(
        "seed", help="Seed default roles (Admin, User) and the .env admin superuser"
    )
    seed_parser.add_argument("--env-file", default=".env")
    seed_parser.add_argument("--sqlite-path", default="")
    seed_parser.add_argument("--email", default="")

    su_parser = subparsers.add_parser(
        "create-superuser", help="Create or update an Admin superuser from the CLI"
    )
    su_parser.add_argument("--env-file", default=".env")
    su_parser.add_argument("--sqlite-path", default="")
    su_parser.add_argument("--username", default="")
    su_parser.add_argument("--email", default="")
    su_parser.add_argument("--password", default="")
    su_parser.add_argument(
        "--update-env",
        action="store_true",
        help="Also write ADMIN_USERNAME and ADMIN_PASSWORD_HASH into the target .env file",
    )

    # Support running `python -m src.core.seed [--env-file .env] [--sqlite-path ...]` directly
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args or raw_args[0].startswith("-"):
        raw_args = ["seed", *raw_args]

    args = parser.parse_args(raw_args)
    if args.command == "seed":
        return _cmd_seed(args.env_file, args.sqlite_path, args.email)
    if args.command == "create-superuser":
        return _cmd_create_superuser(
            env_file=args.env_file,
            sqlite_path=args.sqlite_path,
            username=args.username,
            email=args.email,
            password=args.password,
            update_env=args.update_env,
        )
    return 1


__all__ = [
    "ALL_EVENT_NAMES",
    "CoreSeedResult",
    "DEFAULT_EVENT_SPECS",
    "DEFAULT_ROLE_SPECS",
    "ROLE_EVENT_NAMES",
    "SeededCatalog",
    "USER_EVENT_NAMES",
    "build_seeded_catalog",
    "main",
    "seed_core",
    "seed_roles",
    "seed_superuser",
]

if __name__ == "__main__":
    raise SystemExit(main())
