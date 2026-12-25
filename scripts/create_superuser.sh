#!/usr/bin/env bash
set -euo pipefail

# Configure or update an active Admin superuser in SQLite (and optionally .env)
# for any independent stackWatch environment.
#
# Usage:
#   ./scripts/create_superuser.sh
#   ./scripts/create_superuser.sh --env-file .env --username owner --email owner@example.com
#   ./scripts/create_superuser.sh --sqlite-path ./state/stackwatch.sqlite3 --no-update-env

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE=".env"
UPDATE_ENV_MODE="auto"
FORWARD_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file)
      ENV_FILE="${2:-.env}"
      FORWARD_ARGS+=("$1" "$ENV_FILE")
      shift 2
      ;;
    --env-file=*)
      ENV_FILE="${1#*=}"
      FORWARD_ARGS+=("$1")
      shift
      ;;
    --update-env)
      UPDATE_ENV_MODE="yes"
      shift
      ;;
    --no-update-env)
      UPDATE_ENV_MODE="no"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH] [--sqlite-path PATH] [--username NAME] [--email EMAIL] [--password PASS] [--update-env|--no-update-env]"
      exit 0
      ;;
    *)
      FORWARD_ARGS+=("$1")
      shift
      ;;
  esac
done

if [ "$UPDATE_ENV_MODE" = "yes" ] || { [ "$UPDATE_ENV_MODE" = "auto" ] && [ -f "$ENV_FILE" ]; }; then
  FORWARD_ARGS+=("--update-env")
fi

if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  exec "$ROOT_DIR/.venv/bin/python" -m src.core.seed create-superuser "${FORWARD_ARGS[@]}"
elif command -v uv >/dev/null 2>&1; then
  exec uv run python -m src.core.seed create-superuser "${FORWARD_ARGS[@]}"
else
  exec python3 -m src.core.seed create-superuser "${FORWARD_ARGS[@]}"
fi
