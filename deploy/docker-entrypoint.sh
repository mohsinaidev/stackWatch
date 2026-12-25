#!/usr/bin/env bash
set -euo pipefail

# Stage read-only host mounts into container-owned 0700/0600 paths so the
# non-root stackwatch user can run OpenSSH (strict key/config ownership) and
# Gunicorn TLS regardless of host UID (macOS 501, Linux 1000, etc.).

APP_USER="stackwatch"
APP_HOME="/home/${APP_USER}"

stage_ssh() {
  local src="/run/stackwatch-ssh"
  local dst="${APP_HOME}/.ssh"
  mkdir -p "${dst}"
  if [ -d "${src}" ] && [ -n "$(ls -A "${src}" 2>/dev/null || true)" ]; then
    cp -RL "${src}/." "${dst}/" 2>/dev/null || cp -R "${src}/." "${dst}/"
  fi
  chown -R "${APP_USER}:${APP_USER}" "${dst}"
  chmod 700 "${dst}"
  find "${dst}" -maxdepth 2 -type f -exec chmod 600 {} + 2>/dev/null || true
  find "${dst}" -maxdepth 2 -type f \( -name "*.pub" -o -name "known_hosts*" \) -exec chmod 644 {} + 2>/dev/null || true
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

stage_ssh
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
