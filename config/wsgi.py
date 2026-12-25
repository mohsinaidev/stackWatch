from __future__ import annotations

from pathlib import Path

from config.app import create_app


def get_app():
    env_path = Path(".env")
    return create_app(env_file=env_path if env_path.is_file() else None)
