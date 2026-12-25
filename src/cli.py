from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from config.settings import load_settings, validate_settings
from src.accounts.services.enrollment import EnrollmentClosedError, EnrollmentPolicy
from src.core.auth import hash_password
from src.storage.db import Database


def cmd_hash_password() -> int:
    password = getpass.getpass("Enter new stackWatch password (min 8 chars, hidden): ")
    confirm_password = getpass.getpass("Confirm password (hidden): ")
    if password != confirm_password:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1
    try:
        digest = hash_password(password)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"ADMIN_PASSWORD_HASH='{digest}'")
    return 0


def cmd_validate_config(env_file: str, require_tls: bool) -> int:
    settings = load_settings(env_file=Path(env_file) if env_file else None)
    report = validate_settings(settings, require_tls_files=require_tls)
    for warning in report.warnings:
        print(f"WARNING: {warning}")
    for error in report.errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if report.ok:
        print("Configuration validation passed.")
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stackwatch", description="stackWatch CLI utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "hash-password", help="Prompt without echo and output a salted scrypt ADMIN_PASSWORD_HASH"
    )

    validate_parser = subparsers.add_parser(
        "validate-config", help="Validate .env settings without external network calls"
    )
    validate_parser.add_argument("--env-file", default=".env")
    validate_parser.add_argument("--require-tls", action="store_true")

    enrollment_parser = subparsers.add_parser(
        "enrollment", help="Manage local enrollment policy without contacting monitored servers"
    )
    enrollment_parser.add_argument("action", choices=("status", "open", "close"))
    enrollment_parser.add_argument("--env-file", default=".env")

    args = parser.parse_args(argv)
    if args.command == "hash-password":
        return cmd_hash_password()
    if args.command == "validate-config":
        return cmd_validate_config(args.env_file, args.require_tls)
    if args.command == "enrollment":
        settings = load_settings(env_file=Path(args.env_file))
        if not settings.enrollment_auto_close:
            print("Enable ENROLLMENT_AUTO_CLOSE in the local configuration first.", file=sys.stderr)
            return 2
        policy = EnrollmentPolicy(Database(settings.sqlite_path), settings)
        try:
            if args.action != "status":
                policy.set_open(args.action == "open")
        except EnrollmentClosedError as error:
            print(str(error), file=sys.stderr)
            return 2
        print(
            f"Enrollment: {'closed (local access only)' if policy.closed else 'open'}. Device limit: {settings.max_devices}."
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
