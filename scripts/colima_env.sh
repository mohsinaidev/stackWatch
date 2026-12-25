#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"

# Read simple KEY=VALUE overrides from .env (process env always takes precedence)
read_dotenv_value() {
  local key="$1"
  local env_file="${STACKWATCH_ENV_FILE:-.env}"
  if [ -f "${env_file}" ]; then
    local line
    line="$(grep -E "^${key}=" "${env_file}" | tail -n 1 || true)"
    if [ -n "${line}" ]; then
      local val="${line#*=}"
      val="${val#\"}"
      val="${val%\"}"
      val="${val#\'}"
      val="${val%\'}"
      printf '%s' "${val}"
    fi
  fi
}

COLIMA_PROFILE="${COLIMA_PROFILE:-$(read_dotenv_value COLIMA_PROFILE)}"
COLIMA_PROFILE="${COLIMA_PROFILE:-stackwatch}"

COLIMA_CPUS="${COLIMA_CPUS:-$(read_dotenv_value COLIMA_CPUS)}"
COLIMA_CPUS="${COLIMA_CPUS:-1}"

COLIMA_MEMORY_GIB="${COLIMA_MEMORY_GIB:-$(read_dotenv_value COLIMA_MEMORY_GIB)}"
COLIMA_MEMORY_GIB="${COLIMA_MEMORY_GIB:-1}"

COLIMA_DISK_GIB="${COLIMA_DISK_GIB:-$(read_dotenv_value COLIMA_DISK_GIB)}"
COLIMA_DISK_GIB="${COLIMA_DISK_GIB:-10}"

STACKWATCH_CONTAINER_MEMORY="${STACKWATCH_CONTAINER_MEMORY:-$(read_dotenv_value STACKWATCH_CONTAINER_MEMORY)}"
STACKWATCH_CONTAINER_MEMORY="${STACKWATCH_CONTAINER_MEMORY:-256m}"

STACKWATCH_CONTAINER_CPUS="${STACKWATCH_CONTAINER_CPUS:-$(read_dotenv_value STACKWATCH_CONTAINER_CPUS)}"
STACKWATCH_CONTAINER_CPUS="${STACKWATCH_CONTAINER_CPUS:-1.0}"

PORT="${PORT:-$(read_dotenv_value PORT)}"
PORT="${PORT:-8443}"

STACKWATCH_HOST_PORT="${STACKWATCH_HOST_PORT:-${PORT}}"
STACKWATCH_SSH_KEY_FILE="${STACKWATCH_SSH_KEY_FILE:-$(read_dotenv_value STACKWATCH_SSH_KEY_FILE)}"
STACKWATCH_CONTAINER_NAME="${STACKWATCH_CONTAINER_NAME:-stackwatch}"

DOCKER_CONTEXT="colima-${COLIMA_PROFILE}"

export PORT STACKWATCH_HOST_PORT STACKWATCH_CONTAINER_MEMORY STACKWATCH_CONTAINER_CPUS
export STACKWATCH_SSH_KEY_FILE STACKWATCH_CONTAINER_NAME

require_colima() {
  if ! command -v colima >/dev/null 2>&1; then
    echo "ERROR: colima is not installed. Install Colima (https://github.com/abiosoft/colima) or run natively with 'make run'." >&2
    exit 1
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker CLI is not installed." >&2
    exit 1
  fi
}

is_profile_running() {
  colima status --profile "${COLIMA_PROFILE}" >/dev/null 2>&1
}

ensure_vm() {
  require_colima
  if is_profile_running; then
    echo "Colima profile '${COLIMA_PROFILE}' is already running."
  else
    echo "Starting Colima profile '${COLIMA_PROFILE}' (CPU=${COLIMA_CPUS}, RAM=${COLIMA_MEMORY_GIB}GiB, Disk=${COLIMA_DISK_GIB}GiB)..."
    local -a start_args=(
      --profile "${COLIMA_PROFILE}"
      --cpu "${COLIMA_CPUS}"
      --memory "${COLIMA_MEMORY_GIB}"
      --disk "${COLIMA_DISK_GIB}"
      --runtime docker
      --kubernetes=false
      --activate=false
    )
    if [[ "${REPO_ROOT}" != "${HOME}"* ]]; then
      start_args+=(--mount "${HOME}:w" --mount "${REPO_ROOT}:w")
    fi
    colima start "${start_args[@]}"
  fi
  docker --context "${DOCKER_CONTEXT}" info --format 'Colima Docker ready: {{.ServerVersion}} (VM MemTotal={{.MemTotal}} bytes, Context='"${DOCKER_CONTEXT}"')'
}

check_port_conflict() {
  # If our container is already running on this context, compose up recreates cleanly.
  if docker --context "${DOCKER_CONTEXT}" ps --format '{{.Names}}' 2>/dev/null | grep -qx "${STACKWATCH_CONTAINER_NAME}"; then
    return 0
  fi
  if command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -qE "[:.]${STACKWATCH_HOST_PORT}[[:space:]]"; then
    echo "WARNING: Port ${STACKWATCH_HOST_PORT} is already in use on this host." >&2
    echo "Stop the existing listener (e.g. a local 'make run' Gunicorn process) or override STACKWATCH_HOST_PORT before starting in Colima." >&2
    return 1
  fi
  return 0
}

wait_for_health() {
  local deadline=$((SECONDS + 35))
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    if command -v curl >/dev/null 2>&1; then
      if curl -ksSf "https://127.0.0.1:${STACKWATCH_HOST_PORT}/healthz" >/dev/null 2>&1; then
        echo "stackWatch is healthy at https://127.0.0.1:${STACKWATCH_HOST_PORT}/healthz"
        return 0
      fi
    else
      if docker --context "${DOCKER_CONTEXT}" inspect --format '{{.State.Health.Status}}' "${STACKWATCH_CONTAINER_NAME}" 2>/dev/null | grep -qx "healthy"; then
        echo "stackWatch container reports healthy."
        return 0
      fi
    fi
    sleep 1
  done
  echo "WARNING: stackWatch did not respond to /healthz within 35s. Check logs with: make colima-logs" >&2
  return 1
}

cmd_up() {
  if [ -n "${STACKWATCH_SSH_DIR:-$(read_dotenv_value STACKWATCH_SSH_DIR)}" ]; then
    echo "ERROR: STACKWATCH_SSH_DIR was removed. Select only a monitoring key with STACKWATCH_SSH_KEY_FILE." >&2
    exit 1
  fi
  if [ ! -f "${STACKWATCH_ENV_FILE:-.env}" ]; then
    echo "ERROR: ${STACKWATCH_ENV_FILE:-.env} not found. Run 'make setup' first." >&2
    exit 1
  fi
  if [ -n "${STACKWATCH_SSH_KEY_FILE}" ] && {
    [ ! -f "${STACKWATCH_SSH_KEY_FILE}" ] || [ -L "${STACKWATCH_SSH_KEY_FILE}" ] || [ ! -s "${STACKWATCH_SSH_KEY_FILE}" ];
  }; then
    echo "ERROR: STACKWATCH_SSH_KEY_FILE must select one existing nonempty regular file, not a directory or symlink." >&2
    exit 1
  fi
  ensure_vm
  check_port_conflict
  echo "Building and starting stackWatch in Colima (${DOCKER_CONTEXT}, container RAM cap=${STACKWATCH_CONTAINER_MEMORY}, zero swap)..."
  docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null up -d --build
  wait_for_health || true
  echo ""
  echo "Live container memory stats:"
  docker --context "${DOCKER_CONTEXT}" stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' "${STACKWATCH_CONTAINER_NAME}" || true
}

cmd_status() {
  require_colima
  colima list --profile "${COLIMA_PROFILE}" || true
  if is_profile_running; then
    echo ""
    docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null ps || true
    echo ""
    docker --context "${DOCKER_CONTEXT}" stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' "${STACKWATCH_CONTAINER_NAME}" 2>/dev/null || true
  fi
}

cmd_logs() {
  require_colima
  docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null logs -f --tail=100
}

cmd_down() {
  require_colima
  if is_profile_running; then
    docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null down
  fi
}

cmd_stop() {
  require_colima
  if is_profile_running; then
    docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null down || true
    colima stop --profile "${COLIMA_PROFILE}"
  else
    echo "Colima profile '${COLIMA_PROFILE}' is already stopped."
  fi
}

cmd_delete() {
  require_colima
  if is_profile_running; then
    docker --context "${DOCKER_CONTEXT}" compose --env-file /dev/null down || true
  fi
  colima delete --profile "${COLIMA_PROFILE}" --force
}

ACTION="${1:-up}"
case "${ACTION}" in
  ensure|start) ensure_vm ;;
  up)           cmd_up ;;
  status)       cmd_status ;;
  logs)         cmd_logs ;;
  down)         cmd_down ;;
  stop)         cmd_stop ;;
  delete)       cmd_delete ;;
  *)
    echo "Usage: $0 {ensure|start|up|status|logs|down|stop|delete}" >&2
    exit 2
    ;;
esac
