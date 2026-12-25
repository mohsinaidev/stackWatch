# stackWatch Verification Report

This document summarizes the automated verification suite, static analysis checks, and environment-dependent acceptance checks for the current stackWatch codebase.

## Automated checks summary

All automated checks run offline with injected test doubles and make zero external network, SSH, FCM, SMTP, or LLM calls.

| Check | Command | Result |
| --- | --- | --- |
| Python unit & integration tests | `uv run pytest --cov=stackwatch --cov-report=term-missing -v` | 21 passed, 93% statement coverage (`src/stackwatch`) |
| Browser FCM behavior tests | `node --test tests/fcm_notifications.test.cjs` | 4 passed |
| Formatting | `uv run ruff format --check .` | Passed (42 files formatted) |
| Linting | `uv run ruff check .` | Passed (0 issues) |
| Static typing | `uv run mypy src` | Passed (0 issues across 24 source files) |
| Static security analysis (SAST) | `uv run bandit -r src/ --confidence-level high --severity-level medium --format screen` | Passed (0 issues) |
| Secret scanning | `gitleaks detect --no-git --config .gitleaks.toml` | Passed (0 leaks found) |

## Automated test coverage

### Core integration suite (`tests/test_stackwatch.py` — 8 tests)

1. `test_stateless_auth_lifecycle_and_zero_auth_tables` — Confirms SQLite contains no `users`, `sessions`, `login_attempts`, or `enrollments` tables; verifies salted `scrypt` password hashing, login throttling, HMAC-signed cookies, tamper rejection, CSRF verification, session expiry, and instant revocation via `AUTH_CONFIG_VERSION`.
2. `test_simplified_trusted_hosts` — Verifies automatic `Host` and `Origin` trust for `APP_ORIGIN` and loopback hosts, rejection of untrusted hosts and `Origin: null`, and wildcard (`TRUSTED_HOSTS=*`) HTTPS matching while rejecting plain HTTP origins.
3. `test_minimal_web_flow_and_removed_dashboard_routes` — Exercises the Flask app end-to-end: unauthenticated redirects/`401`, `/healthz`, untrusted host `400`, cross-origin `POST` `403`, `Secure` session cookie issuance on login, minimal bell-only `/` screen, `404` on removed dashboard routes, CSRF-protected device registration/test-push/revocation, PWA manifest icons, and service worker rendering without leaking private sender credentials.
4. `test_local_and_ssh_safety_templates_and_timeout` — Verifies allowlisted local Docker CLI and OpenSSH (`StrictHostKeyChecking=yes`, `BatchMode=yes`) command construction, rejection of unsafe aliases/templates/transports, and subprocess timeout cleanup via process groups.
5. `test_collectors_rules_and_mobile_log_push` — Verifies incremental log cursors, overlap deduplication, container-replacement gap flags, secret redaction inside mobile push excerpts, and outbox delivery via FCM transport doubles.
6. `test_uptime_uncertainty_unknown_and_local_network_loss` — Verifies separation of local-network loss from confirmed backend outages, exclusion of unmonitored gaps from healthy time, and confirmed outage interval tracking.
7. `test_local_agent_cli_ai_triage_codex_and_antigravity` — Verifies zero model calls when `LLM_ENABLED=false`, binary resolution without `LLM_API_KEY`, and schema-constrained read-only CLI invocations for both Antigravity (`agy`) and Codex (`codex`).
8. `test_redaction_lock_report_and_gunicorn_hooks` — Verifies credential redaction and HTML escaping, `flock` singleton lock contention/release (`ProcessLock`), timezone-aware daily report boundaries and idempotency, Gunicorn `post_worker_init`/`worker_exit` hooks, Jinja2 template compilation, Python bytecode compilation, and `scripts/gen_certs.sh` certificate generation (`0600` private keys + separate public CA).

### Comprehensive unit & edge-case suite (`tests/test_full_coverage.py` — 13 tests)

1. `test_cli_and_wsgi` — CLI `hash-password` and `validate-config` exit codes/paths and `stackwatch.wsgi:get_app()`.
2. `test_config_dotenv_and_validation_errors` — `.env` parsing, fail-closed validation across auth, TLS, environments, timezones, FCM, SMTP, and local AI CLI settings.
3. `test_redactor_ansi_and_auth_edges` — ANSI escape stripping, secret pattern scrubbing (Bearer, JWT, AWS/GitHub/Google/API keys, URL credentials, PEM keys), truncation markers, UTC ISO helpers, and auth edge cases.
4. `test_db_prune_retention_and_rollback` — `RETENTION_DAYS` pruning of observations and resolved incidents while preserving open incidents, plus `BEGIN IMMEDIATE` transaction rollback.
5. `test_availability_collector_and_probe_errors` — Scheme validation (`http`/`https` only), HTTP/timeout/URL error classification, consecutive failure counting, and maintenance window exclusion.
6. `test_ssh_and_local_templates` — All seven approved templates, identity/known-hosts flags, argument rejections, and bounded stdout/stderr truncation.
7. `test_docker_events_logs_resources_and_deployments` — Docker 256-event buffer gap detection, malformed JSON handling, host disk/memory parsing (`df -P /`, `free -m`), and deployment operator confidence levels (`verified_account:*`, `unverified_hint`, `unknown`).
8. `test_rules_all_seven_categories_and_ansi_logs` — Rule evaluation across all seven `NOTIFICATION_CATEGORIES` (`availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, `monitor_health`), suppressions, cooldown grouping, escalation, and auto-recovery.
9. `test_supervisor_full_cycle_and_lifecycle` — End-to-end `MonitoringSupervisor.run_once()` cycle, container replacement deployment detection, overlapping-cycle guard, collector failure `monitor_health` alerts, and thread/lock `start()`/`stop()` lifecycle.
10. `test_devices_and_fcm_delivery` — Token length and `MAX_DEVICES` enforcement, subscription TTL expiry, outbox retry backoff, permanent `UNREGISTERED` token invalidation, and `FCMHttpV1Transport` error handling.
11. `test_email_report_modes_and_failures` — SMTP `starttls` and `ssl` modes, rich HTML/text report rendering (incidents, deployments, collection gaps, AI notes), and delivery failure tracking.
12. `test_ai_investigator_edges_and_tools` — JSON envelope extraction, read-only tool allowlist enforcement, per-incident budget limits, and safe fallback on CLI errors.
13. `test_web_app_edge_routes` — `/setup/certificate` and `/setup/certificate/ca.crt` private-key refusal (`403`), login failure handling, CSRF rejection (`403`), test-push rate limiting (`429`), and `/logout`.

### Browser FCM behavior suite (`tests/fcm_notifications.test.cjs` — 4 tests)

1. Foreground delivery survives navigation without triggering a new permission prompt or device subscription.
2. Re-enrolling keeps a single foreground message handler and posts with `X-CSRF-Token`.
3. Loading an authenticated page never proactively requests notification permission.
4. Failed service-worker registration (such as an untrusted TLS certificate) reports setup failure and never enrolls a device.

## Operator-assisted acceptance checks (environment-dependent)

The following checks depend on live devices, credentials, and target hosts and must be verified in the operator's deployment environment:

- [ ] Install and trust the local Root CA (`certs/ca.crt` or `mkcert`) on target desktop/mobile devices and verify HTTPS access without certificate warnings.
- [ ] On iOS (16.4+), add `APP_ORIGIN` to the Home Screen from Safari, sign in inside the installed PWA, grant notification permission, and verify device registration under `/api/devices`.
- [ ] Confirm live foreground, background, and locked-screen Web Push display via Firebase Cloud Messaging HTTP v1, followed by device revocation (`DELETE /api/devices/<id>`).
- [ ] Verify non-interactive OpenSSH key connectivity (`StrictHostKeyChecking=yes`, `BatchMode=yes`) and read-only Docker access against target remote hosts.
- [ ] Verify daily HTML and plain-text digest delivery and rendering over the configured SMTP provider (if `EMAIL_ENABLED=true`).
- [ ] Verify local read-only CLI triage execution with installed `agy` or `codex` binaries (if `LLM_ENABLED=true`).
