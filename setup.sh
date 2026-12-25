#!/usr/bin/env bash
set -euo pipefail

echo "=== stackWatch Setup ==="

# 1. Resolve or install uv
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
  if command -v curl >/dev/null 2>&1; then
    echo "uv not found; installing uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  else
    echo "ERROR: uv is not installed and curl is unavailable. Install uv from https://docs.astral.sh/uv/ and re-run make setup." >&2
    exit 1
  fi
fi
echo "Using uv: $(command -v uv)"

# 2. Sync runtime and dev dependencies (installs matching Python if needed)
echo "Syncing dependencies with uv..."
uv sync --all-groups

# 3. Create required directory structure with safe permissions
mkdir -p certs credentials state
chmod 700 certs credentials
echo "Ensured directories: certs/ (0700), credentials/ (0700), state/"

# 4. Initialize .env only if missing
NEEDS_PASSWORD=0
if [ -f .env ]; then
  chmod 600 .env
  echo ".env already exists; leaving it untouched."
else
  cp .env.example .env
  chmod 600 .env
  NEW_SECRET="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
  .venv/bin/python -c '
from pathlib import Path
import sys
p = Path(".env")
text = p.read_text(encoding="utf-8")
old = "SESSION_SECRET=REPLACE_WITH_AT_LEAST_32_RANDOM_CHARACTERS_HEX"
new = f"SESSION_SECRET={sys.argv[1]}"
p.write_text(text.replace(old, new, 1), encoding="utf-8")
' "$NEW_SECRET"
  chmod 600 .env
  NEEDS_PASSWORD=1
  echo "Created .env from .env.example (0600) with a generated SESSION_SECRET."
fi

# 5. Ensure TLS certificates exist (non-destructive)
if [ -f certs/server.crt ] && [ -f certs/server.key ]; then
  echo "TLS certificates already exist in certs/; leaving them untouched."
else
  PRIMARY_IP="$(.venv/bin/python -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('8.8.8.8', 1)); print(s.getsockname()[0])" 2>/dev/null || echo "")"
  if [ -n "$PRIMARY_IP" ]; then
    HOSTS="localhost 127.0.0.1 stackwatch.local $PRIMARY_IP"
    echo "Detected primary LAN IP: $PRIMARY_IP"
  else
    HOSTS="localhost 127.0.0.1 stackwatch.local"
    echo "Could not detect primary LAN IP; using localhost, 127.0.0.1, and stackwatch.local."
  fi

  if command -v mkcert >/dev/null 2>&1; then
    echo "Generating locally trusted certificates with mkcert for: $HOSTS"
    # shellcheck disable=SC2086
    mkcert -cert-file certs/server.crt -key-file certs/server.key $HOSTS
    chmod 600 certs/server.key
    CAROOT="$(mkcert -CAROOT 2>/dev/null || echo "")"
    if [ ! -f certs/ca.crt ] && [ -n "$CAROOT" ] && [ -f "$CAROOT/rootCA.pem" ]; then
      cp "$CAROOT/rootCA.pem" certs/ca.crt
      echo "Copied public mkcert Root CA to certs/ca.crt"
    fi
  elif command -v openssl >/dev/null 2>&1; then
    echo "mkcert not found; generating private CA and SAN server cert via scripts/gen_certs.sh..."
    bash scripts/gen_certs.sh ./certs stackwatch.local "${PRIMARY_IP:-127.0.0.1}"
  else
    echo "WARNING: Neither mkcert nor openssl is installed. Install one of them and re-run make setup."
  fi
fi

# 6. Seed default roles and configured admin user
echo "Seeding default roles and admin superuser..."
uv run python -m src.core.seed --env-file .env

# 7. Check optional tooling
echo "Checking optional tools:"
for tool in mkcert openssl node gitleaks colima docker ssh; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "  [ok] $tool ($(command -v "$tool"))"
  else
    echo "  [missing] $tool (optional)"
  fi
done

# Resolve Colima toggle (.env fallback, process env overrides; default true when colima is installed)
COLIMA_ENABLED_VAL="${COLIMA_ENABLED:-}"
if [ -z "$COLIMA_ENABLED_VAL" ] && [ -f .env ]; then
  COLIMA_ENABLED_VAL="$(grep -E '^COLIMA_ENABLED=' .env | tail -n 1 | cut -d= -f2- | tr -d "\"'" | tr '[:upper:]' '[:lower:]' || true)"
fi
COLIMA_ENABLED_VAL="${COLIMA_ENABLED_VAL:-true}"

# 8. Validate configuration and optionally start dedicated Colima RAM-bounded environment
if grep -q "REPLACE_ME_SALT" .env 2>/dev/null || [ "$NEEDS_PASSWORD" -eq 1 ]; then
  if [ "$COLIMA_ENABLED_VAL" != "false" ] && [ "$COLIMA_ENABLED_VAL" != "0" ] && command -v colima >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
    echo ""
    echo "Provisioning dedicated Colima VM environment (RAM-bounded profile)..."
    chmod +x scripts/colima_env.sh
    ./scripts/colima_env.sh ensure
  fi
  echo ""
  echo "=== Setup complete (admin password required) ==="
  echo "Next steps:"
  echo "  1. Run: make create-superuser  (or: ./scripts/create_superuser.sh)"
  echo "  2. Optionally seed permissions: make seed-permissions"
  echo "  3. Start server in Colima: make colima-up  (or natively: make validate && make run)"
else
  echo "Validating .env configuration..."
  uv run stackwatch validate-config --env-file .env --require-tls

  if [ "$COLIMA_ENABLED_VAL" != "false" ] && [ "$COLIMA_ENABLED_VAL" != "0" ] && command -v colima >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
    echo ""
    echo "Starting stackWatch in dedicated Colima RAM-bounded environment..."
    chmod +x scripts/colima_env.sh
    ./scripts/colima_env.sh up
    echo ""
    echo "=== Setup complete! stackWatch is running inside Colima ==="
    echo "Manage with: make colima-status | make colima-logs | make colima-down | make colima-stop"
  else
    echo ""
    echo "=== Setup complete! Next step: make run ==="
    if [ "$COLIMA_ENABLED_VAL" != "false" ] && [ "$COLIMA_ENABLED_VAL" != "0" ]; then
      echo "(Tip: install Colima + Docker or set COLIMA_ENABLED=false to run directly with 'make run' / systemd.)"
    fi
  fi
fi
