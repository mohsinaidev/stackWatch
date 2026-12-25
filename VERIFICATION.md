# Verification

What was checked on the current codebase, how to re-run it, and what still has to be tried by hand on real devices and hosts.

## Automated checks

Last run on 2026-12-25 against the current working tree. The tests use injected test doubles for SSH, HTTP, FCM, SMTP, and the AI CLIs, so they make no outside network calls. Some tests start local processes, and the certificate test needs `openssl` on `PATH`.

| Check | Command | Result |
| --- | --- | --- |
| Python tests | `uv run pytest --cov=config --cov=src --cov-report=term-missing -v` | 51 passed, 94% statement coverage of `config` + `src` |
| Browser FCM tests | `node --test tests/fcm_notifications.test.cjs` | 4 passed |
| Formatting | `uv run ruff format --check --diff .` | 130 files already formatted |
| Lint | `uv run ruff check .` | No issues |
| Types | `uv run mypy config src` | No issues in 105 source files |
| Bandit (local gate) | `uv run bandit -r config/ src/ --confidence-level high --severity-level medium` | No issues |
| Dependency audit | `uv run pip-audit` | No known vulnerabilities |
| Secret scan | `gitleaks detect --config .gitleaks.toml` | No leaks |
| Isolated RAM & cgroup v2 cap benchmark | `make benchmark-ram` | Steady state ~43–47 MiB PSS; 30-day DB + 24h report peak 54.59 MiB; 4x concurrent `scrypt` floor 112 MiB (96 MiB OOM-kills, 112 MiB+ passes); 60 s soak delta -0.61 MiB ([docs/ram-sizing.md](docs/ram-sizing.md)) |
| Colima RAM-bounded container runtime | `scripts/colima_env.sh up` (`colima-stackwatch`: 1 CPU, 1 GiB VM, `256m` zero-swap container cap) | `/healthz` 200 OK, `scrypt` login + CSRF + heartbeats API verified, non-root `stackwatch` user, `OpenSSH_10.0p2` staged `0700`/`0600`, live usage `50.95–51.06 MiB / 256 MiB` |

Coverage is a statement count, not proof that every path is right. Two features with tests do not run in production yet: deployment detection (the test seeds a container ID that the supervisor never stores) and the local network check (the test injects a `local_net_check` that `create_app()` does not pass by default).

## What the tests cover

### `tests/test_stackwatch.py` (8 tests)

1. `test_stateless_auth_lifecycle_and_zero_auth_tables`: SQLite has no `users`, `sessions`, `login_attempts`, or `enrollments` tables; `scrypt` hashing, login throttling, signed cookies, tamper rejection, CSRF, expiry, and invalidation through `AUTH_CONFIG_VERSION`.
2. `test_simplified_trusted_hosts`: `Host` and `Origin` trust for `APP_ORIGIN` and loopback, rejection of untrusted hosts and `Origin: null`, and `TRUSTED_HOSTS=*` accepting HTTPS but not plain HTTP origins.
3. `test_minimal_web_flow_and_removed_dashboard_routes`: the Flask app end to end, including unauthenticated redirects and `401`, `/healthz`, untrusted host `400`, cross-origin `POST` `403`, `Secure` cookie on login, the bell-only `/` page, `404` on removed dashboard routes, CSRF on device registration, test push, and revocation, PWA manifest icons, and a service worker that does not include server credentials.
4. `test_local_and_ssh_safety_templates_and_timeout`: command construction for local Docker and OpenSSH, rejection of unsafe aliases, templates, and transports, and process-group cleanup on timeout.
5. `test_collectors_rules_and_mobile_log_push`: incremental log cursors, overlap deduplication, container-replacement gap flags, redaction in push excerpts, and outbox delivery through a fake FCM transport.
6. `test_uptime_uncertainty_unknown_and_local_network_loss`: keeping local network loss apart from confirmed outages (with an injected network check), excluding unmonitored gaps from healthy time, and outage interval tracking.
7. `test_local_agent_cli_ai_triage_codex_and_antigravity`: no model calls when `LLM_ENABLED=false`, binary lookup without `LLM_API_KEY`, and the CLI arguments used for `agy` and `codex`.
8. `test_redaction_lock_report_and_gunicorn_hooks`: redaction and HTML escaping, `ProcessLock` contention and release, daily report boundaries and idempotency, the Gunicorn `post_worker_init` and `worker_exit` hooks, Jinja2 template compilation, bytecode compilation, and `scripts/gen_certs.sh` (`0600` private keys and a separate public CA file).

### `tests/test_full_coverage.py` (13 tests)

1. `test_cli_and_wsgi`: `hash-password` and `validate-config` exit codes, and `config.wsgi:get_app()`.
2. `test_config_dotenv_and_validation_errors`: `.env` parsing and validation errors for auth, TLS, environments, timezones, FCM, SMTP, and AI CLI settings.
3. `test_redactor_ansi_and_auth_edges`: ANSI stripping, secret patterns (Bearer, JWT, AWS, GitHub, Google and other API keys, URL credentials, PEM keys), truncation markers, UTC helpers, and auth edge cases.
4. `test_db_prune_retention_and_rollback`: `RETENTION_DAYS` pruning that keeps open incidents, and `BEGIN IMMEDIATE` rollback.
5. `test_availability_collector_and_probe_errors`: `http`/`https` only, HTTP, timeout, and URL error classes, consecutive failure counting, and maintenance windows.
6. `test_ssh_and_local_templates`: all seven templates, identity and known-hosts flags, argument rejection, and stdout/stderr truncation.
7. `test_docker_events_logs_resources_and_deployments`: the 256-event gap flag, malformed JSON, `df -P /` and `free -m` parsing, and operator confidence values (`verified_account:*`, `unverified_hint`, `unknown`).
8. `test_rules_all_seven_categories_and_ansi_logs`: rules across all seven categories, suppressions, cooldown grouping, escalation, and recovery.
9. `test_supervisor_full_cycle_and_lifecycle`: a full `MonitoringSupervisor.run_once()` cycle with a seeded container ID, the overlapping-cycle guard, `monitor_health` alerts on collector failure, and `start()`/`stop()`.
10. `test_devices_and_fcm_delivery`: token length and `MAX_DEVICES`, subscription expiry, outbox retry backoff, `UNREGISTERED` handling, and `FCMHttpV1Transport` errors.
11. `test_email_report_modes_and_failures`: SMTP `starttls` and `ssl`, HTML and text rendering, and failed delivery tracking.
12. `test_ai_investigator_edges_and_tools`: JSON extraction from CLI output, the tool allowlist, per-incident limits, and fallback on CLI errors.
13. `test_web_app_edge_routes`: `/setup/certificate` and `ca.crt` refusing private keys (`403`), failed login, CSRF rejection (`403`), test-push rate limit (`429`), and `/logout`.

### `tests/fcm_notifications.test.cjs` (4 tests)

1. A foreground message still shows after navigation, without a new permission prompt or a new subscription.
2. Enrolling again keeps a single foreground handler and sends `X-CSRF-Token`.
3. An authenticated page load does not ask for notification permission on its own.
4. If service worker registration fails (for example, the TLS certificate is not trusted), setup reports the failure and no device is enrolled.

## Manual checks on a real deployment

These need real devices, credentials, and hosts, and have to be done in your own environment:

- [ ] Install and trust the local Root CA (`certs/ca.crt` or `mkcert`) on each desktop and phone, and confirm HTTPS loads without a warning.
- [ ] On iOS 16.4 or newer, add `APP_ORIGIN` to the Home Screen from Safari, sign in inside the installed app, allow notifications, and confirm the device appears in `/api/devices`.
- [ ] Confirm pushes show in the foreground, in the background, and on the lock screen, then revoke the device (`DELETE /api/devices/<id>`).
- [ ] Confirm the SSH key connects non-interactively (`StrictHostKeyChecking=yes`, `BatchMode=yes`) and can run the Docker read commands on each target.
- [ ] If `EMAIL_ENABLED=true`, confirm the daily HTML and plain-text digest arrives and renders.
- [ ] If `LLM_ENABLED=true`, confirm triage runs with the installed `agy` or `codex` binary.
