#!/usr/bin/env bash
set -euo pipefail

# Run manually against an environment you own. No credentials are needed.
if [[ $# -ne 1 || ! "$1" =~ ^https://[^/@?#[:space:]]+/?$ ]]; then
  printf 'Usage: bash %s https://your-backend-host\n' "$0" >&2
  exit 2
fi

command -v curl >/dev/null || { printf 'curl is required.\n' >&2; exit 2; }

test_origin="${1%/}"
test_url="$test_origin/.env.stackwatch-test"
result=0

printf 'Sending three GET requests to a nonexistent test path.\n'
for attempt in 1 2 3; do
  printf 'Request %s/3: ' "$attempt"
  if ! curl --disable --proto '=https' --connect-timeout 5 --max-time 10 \
    --silent --show-error --output /dev/null --write-out 'HTTP %{http_code}\n' \
    --url "$test_url"; then
    result=1
  fi
  if [[ "$attempt" -lt 3 ]]; then
    sleep 1
  fi
done

printf 'Check the request logs and Stack Watch incident history.\n'
printf 'Nginx-handled requests require Nginx access-log collection to generate alerts.\n'
exit "$result"
