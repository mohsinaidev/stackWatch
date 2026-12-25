# Configuration reference

stackWatch reads settings from process environment variables first, then falls back to a `.env` file (`src/stackwatch/core/config.py`). Process environment variables always win over `.env`.

Startup fails closed: `create_app()` calls `validate_settings()` and raises `RuntimeError` if any required auth, TLS, storage, environment, timezone, or enabled integration setting is invalid. Run `uv run stackwatch validate-config --env-file .env --require-tls` (or `make validate`) before starting the server.

## Identifier validation rules

Every environment setting that gets passed into a read-only SSH or Docker Compose command is checked against strict regexes so unsafe input cannot break out of command templates:

| Parameter group | Regex | Notes |
| --- | --- | --- |
| `*_SSH_HOST_ALIAS`, `*_COMPOSE_PROJECT`, `LOCAL_DOCKER_CONTEXT` | `^[A-Za-z0-9._-]{1,64}$` | Checked at startup and before execution; `LOCAL_DOCKER_CONTEXT` also cannot start with `-` |
| `*_SERVICES` entries | `^[A-Za-z0-9._-]{1,64}$` | Comma-separated list; `compose_logs` rejects services outside this list |
| `*_COMPOSE_DIRECTORY`, `*_AUDIT_SOURCE` | `^/[A-Za-z0-9._/-]{1,255}$` | Must be an absolute path (`*_COMPOSE_DIRECTORY` is checked at startup and runtime; `*_AUDIT_SOURCE` is checked before `audit_tail` runs) |
| `*_COMPOSE_FILES` entries | `^[A-Za-z0-9._:/@-]{1,128}$` | `..` path traversal sequences are rejected |
| `REPORT_SEND_TIME` | `^([01]\d\|2[0-3]):([0-5]\d)$` | 24-hour `HH:MM` format |

Boolean settings accept `1`, `true`, `yes`, or `on` (case-insensitive). Empty or omitted values use the default.

## Authentication and sessions

Single-owner login credentials live only in `.env` or the process environment. SQLite holds no user or session tables.

| Variable | Default | Min / constraint | Description |
| --- | --- | --- | --- |
| `ADMIN_USERNAME` | `owner` | Non-empty | Sign-in username checked in constant time |
| `ADMIN_PASSWORD_HASH` | *(required)* | Must start with `scrypt$` | Salted `scrypt` hash from `uv run stackwatch hash-password` |
| `SESSION_SECRET` | *(required)* | Length >= 32 | HMAC-SHA256 signing key for `sw_session` cookies and Flask `SECRET_KEY` |
| `AUTH_CONFIG_VERSION` | `1` | String | Stored inside every session cookie; change this value to log out all active sessions right away |
| `SESSION_TTL_SECONDS` | `43200` | `>= 300` | Cookie lifetime in seconds (default 12 hours) |

## Serving, TLS, and trusted hosts

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `APP_ORIGIN` | `https://localhost:8443` | Must be valid `https://` URL | Canonical HTTPS origin used for `Secure` cookies, push icon URLs, and `Origin` checks |
| `BIND_HOST` | `0.0.0.0` | Host/IP | Gunicorn bind address read by `gunicorn.conf.py` |
| `PORT` | `8443` | `>= 1` | Gunicorn bind port |
| `TRUSTED_HOSTS` | *(empty)* | CSV of hosts or `*` | Optional extra allowed `Host` headers. Loopback (`localhost`, `127.0.0.1`, `::1`) and the host from `APP_ORIGIN` are always trusted. Set `*` if your LAN IP changes |
| `TLS_CERT_FILE` | *(required for HTTPS)* | Existing file | Server TLS certificate served by Gunicorn |
| `TLS_KEY_FILE` | *(required for HTTPS)* | Existing file (recommended `0600`) | Server TLS private key served by Gunicorn |
| `PUBLIC_CA_CERT_FILE` | *(empty)* | Optional `.crt`/`.cer`/`.pem` | Public Root CA served at `/setup/certificate/ca.crt` for iPhone setup; refuses any file containing `PRIVATE KEY` |

## Local state and retention

| Variable | Default | Min | Description |
| --- | --- | --- | --- |
| `STATE_DIRECTORY` | `./state` | Writable dir | Directory holding `supervisor.lock` and the default SQLite database |
| `SQLITE_PATH` | `<STATE_DIRECTORY>/stackwatch.sqlite3` | Writable path | Explicit SQLite file path (created with `0600` permissions) |
| `RETENTION_DAYS` | `30` | `>= 1` | Days to keep observations, logs, Docker events, and resolved incidents |
| `MAX_STATE_BYTES` | `268435456` | `>= 1048576` | Configured local state size budget in bytes (default 256 MiB; parsed at startup, not enforced at runtime yet) |

## Monitored environments

stackWatch has three named environment slots: `LOCAL_*`, `PRODUCTION_*`, and `STAGING_*`. Disabled slots print a validation warning and are skipped during polling.

| Variable pattern | Default | Notes |
| --- | --- | --- |
| `<ENV>_ENABLED` | `false` | Turns on polling for `local`, `production`, or `staging` |
| `<ENV>_TRANSPORT` | `local` for `LOCAL`, `ssh` for `PRODUCTION`/`STAGING` | `local` is allowed only for the `local` environment |
| `<ENV>_DOCKER_CONTEXT` | `default` | Docker CLI `--context` value when `LOCAL_TRANSPORT=local` |
| `<ENV>_SSH_HOST_ALIAS` | *(empty)* | Host alias from `~/.ssh/config` (required for SSH checks unless you only monitor HTTP) |
| `<ENV>_SSH_IDENTITY_FILE` | *(empty)* | Optional private key passed with `-i <file> -o IdentitiesOnly=yes` |
| `<ENV>_SSH_KNOWN_HOSTS_FILE` | *(empty)* | Optional `UserKnownHostsFile` path; `StrictHostKeyChecking=yes` is always on |
| `<ENV>_COMPOSE_DIRECTORY` | *(empty)* | Absolute project directory passed to `docker compose --project-directory` (required for `local` transport) |
| `<ENV>_COMPOSE_PROJECT` | *(empty)* | Compose project name passed to `-p` and Docker event label filter (required for `local` transport) |
| `<ENV>_COMPOSE_FILES` | *(empty)* | Comma-separated Compose filenames passed via `-f` (for example `docker-compose.yml`) |
| `<ENV>_SERVICES` | *(empty)* | Comma-separated allowlist of Compose service names to collect logs from |
| `<ENV>_HEALTH_URL` | *(empty)* | Independent `http://` or `https://` health endpoint probed every cycle |
| `<ENV>_AUDIT_SOURCE` | *(empty)* | Optional absolute log path used by the `audit_tail` template |

An enabled `production` or `staging` environment needs at least one of `<ENV>_HEALTH_URL` or `<ENV>_SSH_HOST_ALIAS`.

## Collection intervals and alert rules

| Variable | Default | Min | Description |
| --- | --- | --- | --- |
| `HTTP_CHECK_INTERVAL_SECONDS` | `30` | `>= 10` | Target interval between availability probes and uptime sampling window |
| `LOG_CHECK_INTERVAL_SECONDS` | `30` | `>= 10` | Target interval between Docker event and log collection cycles |
| `SSH_TIMEOUT_SECONDS` | `15` | `>= 2` | Per-command subprocess timeout (SSH `ConnectTimeout` is clamped to `2..30` seconds) |
| `MAX_LOG_BYTES_PER_BATCH` | `262144` | `>= 1024` | Max stdout bytes read per collector command before marking output truncated |
| `MAX_CONCURRENT_CHECKS` | `4` | `>= 1` | Concurrency ceiling setting (parsed at startup; cycles currently run sequentially) |
| `HTTP_FAILURE_CONFIRM_THRESHOLD` | `2` | `>= 1` | Consecutive failed HTTP probes needed before opening an outage incident |
| `RULE_5XX_THRESHOLD` | `5` | `>= 1` | HTTP 5xx lines in one log batch needed to open a critical `application_errors` incident |
| `RULE_404_THRESHOLD` | `50` | `>= 1` | HTTP 404 lines in one batch needed to open a `suspicious_activity` warning |
| `RULE_VALIDATION_THRESHOLD` | `30` | `>= 1` | Validation/400/422 lines in one batch needed to open an `application_errors` warning |
| `RULE_AUTH_FAIL_THRESHOLD` | `10` | `>= 1` | Auth failure/401 lines in one batch needed to open a `suspicious_activity` warning |
| `RULE_DISK_PERCENT_THRESHOLD` | `85` | `>= 50` | Root `/` usage percentage that triggers a `resources` warning (`>= 95%` escalates to `critical`) |
| `RULE_MEMORY_PERCENT_THRESHOLD` | `90` | `>= 50` | Host memory usage percentage that triggers a `resources` warning (`>= 95%` escalates to `critical`) |
| `RULE_COOLDOWN_SECONDS` | `600` | `>= 30` | Minimum wait before re-notifying on a recurring open incident |
| `RULE_SUPPRESSIONS` | *(empty)* | CSV | Case-insensitive substrings; `RuleEngine` skips matching log lines |

## Device subscriptions and Firebase Cloud Messaging (FCM)

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `DEVICE_SUBSCRIPTION_TTL_SECONDS` | *(empty / no expiry)* | `>= 60` when set | Optional automatic expiry duration for registered device tokens |
| `MAX_DEVICES` | `10` | `>= 1` | Maximum active (non-revoked) devices allowed at once |
| `FCM_ENABLED` | `false` | Boolean | Enables FCM HTTP v1 push delivery and browser push opt-in |
| `FIREBASE_PROJECT_ID` | *(empty)* | Required if `FCM_ENABLED=true` | Firebase project ID (public browser config + FCM HTTP v1 URL) |
| `FIREBASE_WEB_API_KEY` | *(empty)* | Required if `FCM_ENABLED=true` | Firebase web app API key sent to the browser SDK |
| `FIREBASE_AUTH_DOMAIN` | *(empty)* | Optional string | Firebase web `authDomain` |
| `FIREBASE_APP_ID` | *(empty)* | Required if `FCM_ENABLED=true` | Firebase web app ID |
| `FIREBASE_MESSAGING_SENDER_ID` | *(empty)* | Required if `FCM_ENABLED=true` | Firebase Cloud Messaging sender ID |
| `FIREBASE_VAPID_PUBLIC_KEY` | *(empty)* | Required if `FCM_ENABLED=true` | Web Push VAPID public key passed to `messaging.getToken()` |
| `FIREBASE_CREDENTIALS_FILE` | *(empty)* | Existing file if `FCM_ENABLED=true` | Server-only Google service account JSON path (`0600`); never exposed to browsers |

## Daily email digest (SMTP)

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `EMAIL_ENABLED` | `false` | Boolean | Turns on SMTP delivery of daily reports (reports still get saved locally at `REPORT_SEND_TIME`) |
| `SMTP_HOST` | *(empty)* | Required if `EMAIL_ENABLED=true` | SMTP server hostname (for example `smtp.gmail.com`) |
| `SMTP_PORT` | `587` | `>= 1` | SMTP port (`587` for STARTTLS, `465` for SSL) |
| `SMTP_TLS_MODE` | `starttls` | `starttls`, `ssl`, or `none` | Transport encryption mode for SMTP |
| `SMTP_USERNAME` | *(empty)* | String | Optional SMTP login username |
| `SMTP_PASSWORD` | *(empty)* | String | Optional SMTP password or Gmail App Password |
| `REPORT_FROM` | *(empty)* | Required if `EMAIL_ENABLED=true` | Sender email address |
| `REPORT_TO` | *(empty)* | Required if `EMAIL_ENABLED=true` | Recipient email address |
| `REPORT_TIMEZONE` | `Asia/Karachi` | Valid IANA timezone | Calendar day timezone for daily summaries |
| `REPORT_SEND_TIME` | `08:00` | `HH:MM` (24h) | Earliest local time to build and send yesterday's report |

## Optional local AI triage

| Variable | Default | Min / constraint | Description |
| --- | --- | --- | --- |
| `LLM_ENABLED` | `false` | Boolean | When `false`, zero agent or model calls run |
| `LLM_PROVIDER` | `auto` | `auto`, `antigravity`, `agy`, `codex`, or custom | `auto` checks `agy` first, then `codex` |
| `LLM_MODEL` | *(empty)* | Optional model override | Passed via `--model` to `agy` or `codex` when set |
| `LLM_CLI_BIN` | *(empty)* | Executable path | Explicit path to `agy` or `codex` binary; overrides `PATH` lookup |
| `LLM_API_KEY` | *(empty)* | Required only for non-local providers | Not needed when using local `agy` or `codex` CLIs |
| `LLM_MAX_INPUT_TOKENS` | `4000` | `>= 256` | Approximate input token limit per investigation |
| `LLM_MAX_OUTPUT_TOKENS` | `800` | `>= 64` | Approximate output token limit per investigation |
| `LLM_MAX_TOOL_STEPS` | `4` | `>= 1` | Maximum read-only tool steps per investigation |
| `LLM_MAX_CALLS_PER_INCIDENT` | `1` | `>= 1` | Maximum triage runs recorded for one incident |
| `LLM_MAX_CALLS_PER_DAY` | `20` | `>= 1` | Rolling 24-hour cap on triage runs across all incidents |
| `LLM_TIMEOUT_SECONDS` | `45` | `>= 3` | Timeout for CLI execution before process-group cleanup |
