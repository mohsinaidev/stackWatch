#!/usr/bin/env bash
set -euo pipefail

# Stage explicitly selected secrets into container-owned 0700/0600 paths so the
# non-root stackwatch user can run OpenSSH (strict key ownership) and
# Gunicorn TLS regardless of host UID (macOS 501, Linux 1000, etc.).

APP_USER="stackwatch"
APP_HOME="/home/${APP_USER}"

stage_ssh() {
  local src="$1"
  local dst="$2"
  if [ -e /run/stackwatch-ssh ]; then
    echo "ERROR: Legacy SSH directory mounts are unsupported. Mount only the selected monitoring key file." >&2
    exit 1
  fi
  mkdir -p "${dst}"
  rm -f "${dst}/monitor_key"
  # Compose uses the null device when SSH is not configured.
  if [ -c "${src}" ] && [ "$(stat -c '%t:%T' "${src}")" = "1:3" ]; then
    chown "${APP_USER}:${APP_USER}" "${dst}"
    chmod 700 "${dst}"
    return
  fi
  if [ -e "${src}" ] || [ -L "${src}" ]; then
    if [ ! -f "${src}" ] || [ -L "${src}" ] || [ ! -s "${src}" ]; then
      echo "ERROR: The monitoring key mount must be one nonempty regular file, not a directory or symlink." >&2
      exit 1
    fi
    cp -- "${src}" "${dst}/monitor_key"
    chown "${APP_USER}:${APP_USER}" "${dst}/monitor_key"
    chmod 600 "${dst}/monitor_key"
  fi
  chown "${APP_USER}:${APP_USER}" "${dst}"
  chmod 700 "${dst}"
}

stage_secret_dir() {
  local src="$1"
  local dst="$2"
  mkdir -p "${dst}"
  if [ -d "${src}" ] && [ -n "$(ls -A "${src}" 2>/dev/null || true)" ]; then
    cp -RL "${src}/." "${dst}/" 2>/dev/null || cp -R "${src}/." "${dst}/"
  fi
  chown -R "${APP_USER}:${APP_USER}" "${dst}"
  chmod 700 "${dst}"
  find "${dst}" -maxdepth 2 -type f -exec chmod 600 {} + 2>/dev/null || true
}

stage_ssh "/run/stackwatch-ssh-key" "${APP_HOME}/.ssh"
stage_secret_dir "/run/stackwatch-certs" "/app/certs"
stage_secret_dir "/run/stackwatch-credentials" "/app/credentials"

mkdir -p /app/state
chown "${APP_USER}:${APP_USER}" /app/state 2>/dev/null || true
if [ -f /app/state/stackwatch.sqlite3 ]; then
  chown "${APP_USER}:${APP_USER}" /app/state/stackwatch.sqlite3* 2>/dev/null || true
fi
if [ -f /app/state/supervisor.lock ]; then
  chown "${APP_USER}:${APP_USER}" /app/state/supervisor.lock 2>/dev/null || true
fi

umask 0077
export HOME="${APP_HOME}"
export USER="${APP_USER}"

exec setpriv --reuid="${APP_USER}" --regid="${APP_USER}" --init-groups -- "$@"
