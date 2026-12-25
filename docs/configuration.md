# Configuration reference

Settings come from process environment variables, with a `.env` file as the fallback (`config/settings.py`). When a variable is set in both places, the process environment wins. `config.wsgi.get_app()`, `gunicorn.conf.py`, and the CLI read `./.env` relative to the working directory; calling `create_app()` directly loads no file unless you pass `env_file`. The parser handles plain `KEY=value` lines; it does not support `export` or inline comments.

Startup refuses to run with a bad configuration. Numbers that do not parse or are below their minimum raise `ValueError` in `load_settings()`. Everything else is checked by `validate_settings()`, and `create_app()` raises `RuntimeError` if it reports errors. Run `uv run stackwatch validate-config --env-file .env --require-tls` (or `make validate`) before starting the server.

## Identifier validation

Values that end up inside an SSH or Docker Compose command are checked against allowlist regexes and then passed through `shlex.quote`. Settings for disabled environments are not validated.

| Settings | Regex | Notes |
| --- | --- | --- |
| `*_SSH_HOST_ALIAS`, `*_COMPOSE_PROJECT`, `LOCAL_DOCKER_CONTEXT` | `^[A-Za-z0-9._-]{1,64}$` | Checked at startup and before each command. `LOCAL_DOCKER_CONTEXT` is only checked when `LOCAL_TRANSPORT=local`, and cannot start with `-` |
| `*_SERVICES` entries | `^[A-Za-z0-9._-]{1,64}$` | Comma-separated. When the list is non-empty, `compose_logs` rejects any other service |
| `*_COMPOSE_DIRECTORY`, `*_AUDIT_SOURCE` | `^/[A-Za-z0-9._/-]{1,255}$` | Absolute paths. `*_COMPOSE_DIRECTORY` is checked at startup and before each command; `*_AUDIT_SOURCE` only inside `audit_tail` |
| `*_COMPOSE_FILES` entries | `^[A-Za-z0-9._:/@-]{1,128}$` | Checked at startup only. Entries containing `..` are rejected; absolute paths are allowed |
| `REPORT_SEND_TIME` | `^([01]\d\|2[0-3]):([0-5]\d)$` | 24-hour `HH:MM` |

`*_SSH_IDENTITY_FILE` and `*_SSH_KNOWN_HOSTS_FILE` are not regex-checked. They are passed to `ssh` as separate arguments, not through a shell.

The regexes use `re.match` with `$`, which also accepts a single trailing newline. `.env` parsing strips line endings, so this matters only if you set values through the process environment.

Booleans accept `1`, `true`, `yes`, or `on`, in any case. Empty or missing values use the default.

## Authentication and sessions

The owner's credentials live only in `.env` or the process environment.

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `ADMIN_USERNAME` | `owner` | Non-empty, ASCII | Compared with `hmac.compare_digest` after stripping whitespace. A non-ASCII username sent to `/login` currently causes a 500 |
| `ADMIN_PASSWORD_HASH` | *(required)* | Starts with `scrypt$` | Salted `scrypt` hash from `uv run stackwatch hash-password` |
| `SESSION_SECRET` | *(required)* | At least 32 characters | HMAC-SHA256 key for the `sw_session` cookie, also used as Flask `SECRET_KEY` |
| `AUTH_CONFIG_VERSION` | `1` | String | Stored in every session cookie. Change it and restart to invalidate all sessions |
| `SESSION_TTL_SECONDS` | `43200` | `>= 300` | Cookie lifetime (12 hours by default) |

## Serving, TLS, and trusted hosts

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `APP_ORIGIN` | `https://localhost:8443` | Must be an `https://` URL | Origin used for `Secure` cookies, push icon URLs, and `Origin` checks |
| `BIND_HOST` | `0.0.0.0` | Host or IP | Gunicorn bind address, read by `gunicorn.conf.py` |
| `PORT` | `8443` | `>= 1` | Gunicorn bind port |
| `TRUSTED_HOSTS` | *(empty)* | Comma-separated hosts, or `*` | Extra allowed `Host` values. Loopback (`localhost`, `127.0.0.1`, `::1`) and the host from `APP_ORIGIN` are always trusted. Ports are ignored when matching. `*` turns off the Host check and reduces the Origin check to the scheme, so list hosts explicitly when you can |
| `TLS_CERT_FILE` | *(required)* | Existing file | Server certificate. Required because `APP_ORIGIN` must be HTTPS |
| `TLS_KEY_FILE` | *(required)* | Existing file, `0600` recommended | Server private key |
| `PUBLIC_CA_CERT_FILE` | *(empty)* | Optional `.crt`/`.cer`/`.pem` | Root CA served at `/setup/certificate/ca.crt` for iPhone setup. Files containing `PRIVATE KEY` are refused. A missing file is a warning, not an error |

## Local state and retention

| Variable | Default | Min | Description |
| --- | --- | --- | --- |
| `STATE_DIRECTORY` | `./state` | Writable directory | Holds `supervisor.lock` and the default database. Validation creates it if needed and writes a temporary probe file |
| `SQLITE_PATH` | `<STATE_DIRECTORY>/stackwatch.sqlite3` | Writable path | Database file, chmod `0600` on creation |
| `RETENTION_DAYS` | `3` | `>= 1` | Hot raw retention window (days) before completed UTC days are archived and deleted |
| `MAX_STATE_BYTES` | `268435456` | `>= 1048576` | Hard SQLite state budget (256 MiB across main DB, `-wal`, and `-shm`). When reached, raw `normalized_events` writes pause while health probes, in-memory log-rule evaluation, and alerts continue |
| `ARCHIVE_ENABLED` | `true` | Boolean | Archives expired raw UTC days into `archive_batches` before deleting raw rows |
| `ARCHIVE_AI_ENABLED` | *(inherits `LLM_ENABLED`)* | Boolean | Runs optional tool-free AI review on bounded deterministic summaries before deleting raw batches; holds raw batches pending confirmation when AI is unavailable |
| `ARCHIVE_AI_FALLBACK_ORDER` | `codex,antigravity` | Comma-separated (`codex`, `antigravity`/`agy`) | Ordered local CLI fallback chain used for archive summarization |
| `ARCHIVE_AI_RETRY_INTERVAL_SECONDS` | `21600` | `>= 60` | Delay (seconds, 6 hours by default) between automatic AI retry attempts on pending batches |
| `ARCHIVE_AI_MAX_RETRIES` | `4` | `>= 1` | Maximum automatic AI retry attempts before waiting solely for manual retry or delete confirmation |
| `ARCHIVE_GRACE_HOURS` | `24` | `>= 1` | Informational hold window recorded when AI review is unavailable and a review notification is sent |

## Monitored environments

There are three environment slots: `LOCAL_*`, `PRODUCTION_*`, and `STAGING_*`. Disabled slots produce a validation warning and are skipped.

| Variable | Default | Notes |
| --- | --- | --- |
| `<ENV>_ENABLED` | `false` | Turns on polling for that slot |
| `<ENV>_TRANSPORT` | `local` for `LOCAL`, `ssh` for the others | `local` is only allowed for the `LOCAL` slot |
| `<ENV>_DOCKER_CONTEXT` | `default` | Docker `--context` for local transport |
| `<ENV>_SSH_HOST_ALIAS` | *(empty)* | Required SSH collection label and host-key alias. In legacy native mode only, resolved through SSH config. Leave empty for HTTP-only probes |
| `<ENV>_SSH_HOSTNAME` | *(empty)* | Actual hostname/IP. Required in containers; setting it also enables isolated SSH options in native mode |
| `<ENV>_SSH_USER` | *(empty)* | Explicit monitoring account; required for isolated SSH |
| `<ENV>_SSH_PORT` | `22` | Explicit port, 1–65535 |
| `<ENV>_SSH_HOST_PUBLIC_KEY` | *(empty)* | One independently verified OpenSSH public server key (`algorithm base64-data`). Required for isolated SSH; used to create a temporary known-hosts file inside the runtime |
| `<ENV>_SSH_IDENTITY_FILE` | `STACKWATCH_SSH_KEY_FILE` if set | Optional native per-slot key override, passed as `-i <file> -o IdentitiesOnly=yes`. Containers always use the staged selected key, `/home/stackwatch/.ssh/monitor_key` |
| `<ENV>_SSH_KNOWN_HOSTS_FILE` | *(empty)* | Legacy native `UserKnownHostsFile`. Isolated SSH instead uses the explicit public host-key pin. `StrictHostKeyChecking=yes` remains mandatory |
| `<ENV>_COMPOSE_DIRECTORY` | *(empty)* | Absolute path for `docker compose --project-directory`. Required for local transport |
| `<ENV>_COMPOSE_PROJECT` | *(empty)* | Project name for `-p` and the Docker event label filter. Required for local transport |
| `<ENV>_COMPOSE_FILES` | *(empty)* | Comma-separated Compose files passed with `-f` |
| `<ENV>_SERVICES` | *(empty)* | Comma-separated services to collect logs from |
| `<ENV>_HEALTH_URL` | *(empty)* | `http://` or `https://` URL probed every cycle |
| `<ENV>_EVENT_JOURNAL_PATH` | *(empty)* | Enables durable event replay. Absolute journal path on the monitored host; empty keeps bounded Docker snapshots |
| `<ENV>_EVENT_JOURNAL_READER` | `/usr/local/libexec/stackwatch-event-journal.py` | Pinned absolute path to the standalone read-only export helper |
| `<ENV>_AUDIT_SOURCE` | *(empty)* | Path for the `audit_tail` template. Reserved: no collector calls `audit_tail` yet |

An enabled `production` or `staging` slot needs at least one of `<ENV>_HEALTH_URL` or `<ENV>_SSH_HOST_ALIAS`.

Durable replay requires a manually installed host recorder, a matching Compose
project and a restricted read-only export command. For SSH transport, the alias
is required even when a health URL is set. Its export byte cap must be at most
1048576. See [durable event history](event-history.md) for installation, sequence
cursors, retention limits and verification.

## Collection and alert rules

The supervisor runs one combined cycle (probes plus SSH collection) and then waits `min(HTTP_CHECK_INTERVAL_SECONDS, LOG_CHECK_INTERVAL_SECONDS)` seconds before the next one.

| Variable | Default | Min | Description |
| --- | --- | --- | --- |
| `HTTP_CHECK_INTERVAL_SECONDS` | `30` | `>= 10` | Feeds the wait between cycles, and is the expected probe interval used for uptime gaps |
| `LOG_CHECK_INTERVAL_SECONDS` | `30` | `>= 10` | Feeds the wait between cycles |
| `SSH_TIMEOUT_SECONDS` | `15` | `>= 2` | Timeout per command. SSH `ConnectTimeout` is clamped to 2 to 30 seconds |
| `MAX_LOG_BYTES_PER_BATCH` | `262144` | `>= 1024` | Stdout bytes kept per command. Output is streamed in 8 KiB chunks and capped while reading so oversized output cannot exhaust memory before truncation; excess bytes are discarded and the result is marked truncated. Stderr has a fixed 32 KiB cap |
| `MAX_CONCURRENT_CHECKS` | `4` | `>= 1` | Parsed but unused; cycles run sequentially |
| `HTTP_FAILURE_CONFIRM_THRESHOLD` | `2` | 1 to 10 | Consecutive failed probes before an outage incident opens. Only the last 10 observations are read, so values above 10 never trigger |
| `RULE_5XX_THRESHOLD` | `5` | `>= 1` | 5xx lines in one log batch for a critical `application_errors` incident |
| `RULE_404_THRESHOLD` | `50` | `>= 1` | 404 lines in one batch for a `suspicious_activity` warning |
| `RULE_VALIDATION_THRESHOLD` | `30` | `>= 1` | Validation/400/422 lines in one batch for an `application_errors` warning |
| `RULE_AUTH_FAIL_THRESHOLD` | `10` | `>= 1` | Auth failure/401 lines in one batch for a `suspicious_activity` warning |
| `RULE_DISK_PERCENT_THRESHOLD` | `85` | `>= 50` | Root `/` usage for a `resources` warning; 95% or more is critical |
| `RULE_MEMORY_PERCENT_THRESHOLD` | `90` | `>= 50` | Memory usage for a `resources` warning; 95% or more is critical |
| `RULE_COOLDOWN_SECONDS` | `600` | `>= 30` | A repeat push for an open incident needs this much time since the last one and an `occurrence_count` that is a multiple of 5. Escalation to critical ignores the cooldown |
| `RULE_SUPPRESSIONS` | *(empty)* | Comma-separated | Case-insensitive substrings; matching log lines are skipped |

## Devices and Firebase Cloud Messaging

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `DEVICE_SUBSCRIPTION_TTL_SECONDS` | *(empty, no expiry)* | `>= 60` when set | Optional expiry for registered device tokens |
| `MAX_DEVICES` | `1` | `>= 1` | Maximum active, non-revoked notification devices; includes reactivation. Refreshing an active token does not consume another slot |
| `ENROLLMENT_AUTO_CLOSE` | `false` | Boolean | Native Gunicorn: persist closure at the device limit, invalidate old sessions, reject non-loopback HTTP and rebind onto laptop loopback. Enable explicitly; see [operations](operations.md#one-device-enrollment-then-laptop-only-access-native-gunicorn) for reopening and container/proxy limits |
| `FCM_ENABLED` | `false` | Boolean | Turns on FCM push and the browser opt-in |
| `FIREBASE_PROJECT_ID` | *(empty)* | Required with FCM | Project ID for the browser config and the FCM HTTP v1 URL |
| `FIREBASE_WEB_API_KEY` | *(empty)* | Required with FCM | Web API key for the browser SDK (public by design) |
| `FIREBASE_AUTH_DOMAIN` | *(empty)* | Optional | Firebase web `authDomain` |
| `FIREBASE_APP_ID` | *(empty)* | Required with FCM | Web app ID |
| `FIREBASE_MESSAGING_SENDER_ID` | *(empty)* | Required with FCM | Sender ID |
| `FIREBASE_VAPID_PUBLIC_KEY` | *(empty)* | Required with FCM | VAPID public key for `messaging.getToken()` |
| `FIREBASE_CREDENTIALS_FILE` | *(empty)* | Must exist with FCM | Service account JSON, server side only. The code checks that it exists, not its permissions; `chmod 600` it |

## Daily email digest

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `EMAIL_ENABLED` | `false` | Boolean | Sends the daily report over SMTP. Reports are still built and stored when this is off |
| `SMTP_HOST` | *(empty)* | Required with email | For example `smtp.gmail.com` |
| `SMTP_PORT` | `587` | `>= 1` | `587` for STARTTLS, `465` for SSL |
| `SMTP_TLS_MODE` | `starttls` | `starttls`, `ssl`, or `none` | Connection encryption. No custom SSL context is passed, so certificate checking follows your Python version's defaults |
| `SMTP_USERNAME` | *(empty)* | String | Optional login |
| `SMTP_PASSWORD` | *(empty)* | String | Optional password or Gmail app password |
| `REPORT_FROM` | *(empty)* | Required with email | Sender address |
| `REPORT_TO` | *(empty)* | Required with email | Recipient address |
| `REPORT_TIMEZONE` | `Asia/Karachi` | IANA timezone | Defines the calendar day for reports |
| `REPORT_SEND_TIME` | `08:00` | `HH:MM` | Earliest local time to build and send yesterday's report |

## Optional local AI triage

Only local CLI providers are implemented. Token limits are estimates (characters divided by 4) checked after the CLI returns; they are not passed to the CLI.

| Variable | Default | Constraint | Description |
| --- | --- | --- | --- |
| `LLM_ENABLED` | `false` | Boolean | When off, no agent or model is called |
| `LLM_PROVIDER` | `auto` | `auto`, `antigravity`, `agy`, or `codex` | `auto` tries `agy`, then `codex`. Other values pass validation when `LLM_MODEL` and `LLM_API_KEY` are set, but no HTTP provider exists, so investigations are recorded as `provider_unconfigured` |
| `LLM_MODEL` | *(empty)* | Optional | Passed as `--model` to `agy` or `codex` |
| `LLM_CLI_BIN` | *(empty)* | Executable path | Path to the CLI; overrides the `PATH` lookup |
| `LLM_API_KEY` | *(empty)* | Optional | Only used by validation for custom providers; not needed for `agy` or `codex` |
| `LLM_MAX_INPUT_TOKENS` | `4000` | `>= 256` | Estimated input budget per investigation |
| `LLM_MAX_OUTPUT_TOKENS` | `800` | `>= 64` | Estimated output budget; runs over budget are recorded as failed |
| `LLM_MAX_TOOL_STEPS` | `4` | `>= 1` | Tool step limit. The CLI providers return a final answer in one step, so this has no effect with them |
| `LLM_MAX_CALLS_PER_INCIDENT` | `1` | `>= 1` | Triage runs per incident |
| `LLM_MAX_CALLS_PER_DAY` | `20` | `>= 1` | Triage runs across all incidents in a rolling 24 hours |
| `LLM_TIMEOUT_SECONDS` | `45` | `>= 3` | CLI timeout, after which the process group is killed |

## Colima and container runtime

Read by `setup.sh`, `scripts/colima_env.sh`, and `docker-compose.yml`. Process environment variables override `.env`.

| Variable | Default | Description |
| --- | --- | --- |
| `COLIMA_ENABLED` | `true` | When `true` and both `colima` and `docker` are installed, `make setup` provisions the dedicated Colima VM and starts stackWatch inside it |
| `COLIMA_PROFILE` | `stackwatch` | Dedicated Colima profile name (uses `autoActivate: false` so your `default` Docker context is unchanged) |
| `COLIMA_CPUS` | `1` | vCPUs allocated to the `stackwatch` Colima VM |
| `COLIMA_MEMORY_GIB` | `1` | RAM in GiB allocated to the `stackwatch` Colima VM (hosts Lima Linux + Docker daemon) |
| `COLIMA_DISK_GIB` | `10` | Disk size in GiB for the `stackwatch` Colima VM |
| `STACKWATCH_CONTAINER_MEMORY` | `256m` | Hard zero-swap RAM limit (`mem_limit` and `memswap_limit`) for the stackWatch container (see [docs/ram-sizing.md](ram-sizing.md)) |
| `STACKWATCH_CONTAINER_CPUS` | `1.0` | CPU limit for the stackWatch container |
| `STACKWATCH_SSH_KEY_FILE` | *(empty)* | One existing nonempty private key file mounted read-only. The Colima launcher rejects symlinks. No automatic search or directory fallback; empty mounts `/dev/null` and enables no container SSH identity. Also supplies the default native identity for local config validation |
| `STACKWATCH_CONTAINER_SSH` | `true` in Compose | Runtime marker set by the supplied Compose file. Requires explicit isolated SSH configuration and fixes the container identity path; do not disable it |

`STACKWATCH_SSH_DIR` is removed. The Colima launcher refuses its nonempty legacy
setting on startup; direct Compose no longer references it. See
[SSH isolation and migration](ssh-isolation.md) before recreating an older container.
