# Architecture

stackWatch runs on one host as a small Python service. Its main goal is cutting outage detection time by watching local Docker Compose projects or remote servers over read-only OpenSSH, storing state in one SQLite file, and sending redacted crash and outage alerts to your phone through Firebase Cloud Messaging (FCM) along with optional daily SMTP summaries. Keeping everything in one process avoids the memory, agents, and upkeep of full observability tools like Grafana, Prometheus, or Datadog when you mainly need fast outage alerts on mobile.

## Package layout

Each part of the app lives in its own package under `src/stackwatch/`:

| Package / module | What it does |
| --- | --- |
| `stackwatch.cli` | Local operator CLI (`hash-password`, `validate-config`) with zero external network calls |
| `stackwatch.wsgi` | Production Gunicorn entrypoint (`get_app()`) |
| `stackwatch.core.config` | `.env` loading, typed `Settings`, safe identifier regexes, trusted host/origin checks, and fail-closed `validate_settings()` |
| `stackwatch.core.auth` | Stateless single-owner auth (`scrypt` password checks, HMAC-SHA256 cookies, login throttling, CSRF checks) |
| `stackwatch.core.redactor` | ANSI color-code stripping, secret scrubbing, payload truncation, HTML escaping, and UTC ISO-8601 helpers |
| `stackwatch.storage.db` | SQLite WAL wrapper, `BEGIN IMMEDIATE` transactions, schema setup, and old-row pruning |
| `stackwatch.collectors.ssh` | Seven reviewed read-only command templates run via `subprocess.Popen(..., shell=False)` over SSH or local Docker |
| `stackwatch.collectors.availability` | Independent HTTP health probes and gap-aware uptime math |
| `stackwatch.collectors.docker_logs` | Cursor-based Docker event snapshots, incremental Compose log tailing, disk/memory parsing, and deployment tracking |
| `stackwatch.monitoring.rules` | Deterministic 7-category `RuleEngine`, incident grouping, cooldowns, recovery resolution, and outbox queueing |
| `stackwatch.monitoring.supervisor` | OS-level `flock` singleton guard (`ProcessLock`) and bounded background polling loop (`MonitoringSupervisor`) |
| `stackwatch.notifications.devices` | Authenticated device token registry, environment/category scopes, expiry, and revocation |
| `stackwatch.notifications.fcm` | FCM HTTP v1 sender (`google-auth`) and durable outbox retry loop with exponential backoff |
| `stackwatch.notifications.email_report` | Idempotent daily HTML and plain-text email report builder and SMTP attempt tracker |
| `stackwatch.ai.investigator` | Post-push bounded read-only triage via local `agy` (Antigravity) or `codex` CLIs |
| `stackwatch.web.app` | Minimal Flask UI (sign-in, bell notification opt-in, CA download) and device subscription JSON API |

## Process and concurrency model

Gunicorn runs one `gthread` worker (`workers = 1`, `threads = 4`, `timeout = 60`, `graceful_timeout = 20`) defined in `gunicorn.conf.py`.

1. Flask builds the app inside `create_app()` and keeps service instances in `app.extensions["stackwatch"]`.
2. Gunicorn calls `post_worker_init(worker)`, which starts `supervisor.start()`.
3. `ProcessLock.acquire()` opens `state/supervisor.lock` (`0600`), takes a non-blocking exclusive advisory lock (`fcntl.flock(..., LOCK_EX | LOCK_NB)`), writes the worker PID, and calls fsync. If a second instance starts, it fails right away with `LockAcquisitionError` so two workers never double-poll or send duplicate alerts.
4. A background daemon thread (`stackwatch-supervisor`) runs `run_once()` every `min(HTTP_CHECK_INTERVAL_SECONDS, LOG_CHECK_INTERVAL_SECONDS)` seconds, with a 5-second floor. Inside the process, a non-blocking `threading.Lock` (`_cycle_lock`) skips any overlapping manual or scheduled run.
5. On shutdown, Gunicorn calls `worker_exit(server, worker)`, which sets `_stop_event`, waits up to 5 seconds for the supervisor thread to finish, records a `stopped` heartbeat, and releases `supervisor.lock`. If the process crashes hard, the OS kernel releases the `flock` lock automatically.

## Monitoring cycle data flow

```mermaid
flowchart LR
    Sup["MonitoringSupervisor\n(single flock worker)"]
    Avail["AvailabilityCollector\n(HTTP probe)"]
    Docker["DockerAndLogCollector\n(SSH or local Docker)"]
    Rules["RuleEngine\n(7 categories + dedup)"]
    Redactor["Redactor\n(ANSI strip + secret scrub)"]
    DB[("SQLite WAL\nstate/stackwatch.sqlite3")]
    Push["PushDeliveryService\n(FCM HTTP v1)"]
    AI["AgenticInvestigator\n(optional local agy/codex)"]
    Report["DailyReportService\n(optional SMTP digest)"]

    Sup --> Avail
    Sup --> Docker
    Avail --> Rules
    Docker --> Redactor --> Rules
    Rules --> DB
    DB --> Push
    Sup --> Push
    Push -. "after urgent pushes" .-> AI
    AI --> DB
    Sup --> Report
    Report --> DB
```

Each `_run_cycle()` call runs these steps in order:

1. Probe each enabled environment's `HEALTH_URL` independently of SSH and save the result in `availability_observations`.
2. For each environment with `SSH_HOST_ALIAS` or `transport = local`, run `docker_events_snapshot`, incremental `compose_logs` for each configured service, and `host_resources` (`df -P /`, `free -m`, `docker stats`). Open a `monitor_health` incident if any collector step fails, and auto-resolve it when the step succeeds again.
3. Run the collected events through `RuleEngine`, writing incidents, timeline entries, and pending `outbox_notifications` rows in one `BEGIN IMMEDIATE` transaction.
4. Send pending and retry-eligible rows from `outbox_notifications` via `PushDeliveryService.process_pending_outbox()` before running any AI triage, so slow local CLI inference never holds up mobile alerts.
5. If `LLM_ENABLED=true` and open incidents came out of the cycle, run bounded read-only triage for each distinct incident ID within per-incident and daily caps.
6. Check whether local wall-clock time in `REPORT_TIMEZONE` has passed `REPORT_SEND_TIME`. If so, generate yesterday's idempotent daily report and send it over SMTP when `EMAIL_ENABLED=true`.
7. Delete expired rows older than `RETENTION_DAYS` and update `worker_heartbeats`.

## Persistence model

`Database` opens SQLite with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, and `0600` file permissions. Every write uses `BEGIN IMMEDIATE` so Flask request threads and the supervisor thread wait cleanly in line without mid-transaction deadlocks.

SQLite holds zero user or session tables. Login credentials and session validation come only from `.env` and signed cookies.

| Table | Purpose | Retention behavior |
| --- | --- | --- |
| `devices` | Registered FCM device tokens (SHA-256 hash + token value), environment/category scopes, and status (`active`, `revoked`, `invalid_token`) | Kept until revoked or replaced |
| `collection_cursors` | Last collected timestamp, container ID, and gap flags per source key (`docker_events:<env>`, `logs:<env>:<service>`) | Updated in place |
| `availability_observations` | Raw HTTP probe status, HTTP code, latency, error class, and `local_network_ok` | Pruned after `RETENTION_DAYS` |
| `maintenance_windows` | Planned maintenance spans excluded from unplanned downtime math | Kept |
| `docker_events` | Redacted Docker container lifecycle events (action, exit code, OOM flag, image) | Pruned after `RETENTION_DAYS` |
| `normalized_events` | Redacted, deduplicated log lines keyed by SHA-256 of `(env, service, timestamp, message)` | Pruned after `RETENTION_DAYS` |
| `incidents` | Grouped open, acknowledged, and resolved incidents with fingerprint, count, severity, and JSON evidence | Resolved rows pruned after `RETENTION_DAYS`; active incidents kept |
| `incident_timeline` | Append-only audit trail (`opened`, `grouped_occurrence`, `escalated`, `resolved`) linked to `incidents` | Cascades on incident delete |
| `deployments` | Observed container replacements with image ref and explicit `operator_confidence` (`unknown` when unverified) | Kept |
| `outbox_notifications` | Durable push queue deduplicated by `dedup_key`, tracking attempts and backoff schedule | Kept |
| `delivery_attempts` | Per-device FCM attempt log recording `provider_accepted`, `invalid_registration`, `retryable_error`, or `failed` | Cascades on outbox delete |
| `report_runs` | One logical daily report per `(report_date, timezone)` enforced by `UNIQUE(report_run_key)` | Kept |
| `report_attempts` | Separate SMTP send attempts (`smtp_accepted`, `failed`, `skipped_disabled`) per report run | Cascades on report delete |
| `worker_heartbeats` | Latest PID, status, and last successful cycle timestamp for the `supervisor` worker | Updated in place |
| `llm_investigations` | Schema-validated triage outputs, token counts, tool steps, and failure details | Cascades on incident delete |

## Alert rules and deduplication

`RuleEngine` (`RULE_VERSION = "2.0.0"`) maps incoming signals to seven categories: `availability`, `recovery`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`.

### Deterministic signal mapping

| Source | Condition | Category | Severity | Auto-recovery |
| --- | --- | --- | --- | --- |
| HTTP probe | Consecutive non-network-uncertain failures >= `HTTP_FAILURE_CONFIRM_THRESHOLD` | `availability` | `critical` | Yes, on `up` |
| Docker event | `oom` or `oom_killed=true` | `resources` | `critical` | Yes, on `start` |
| Docker event | `unhealthy` | `availability` | `critical` | Yes, on `healthy` |
| Docker event | `die` with non-zero exit code (`137`/`139` critical, others warning) | `availability` | `critical` / `warning` | Yes, on `start` |
| Docker event | `stop`, `kill`, or `restart` | `availability` | `warning` | `stop`/`kill` on `start` |
| Container ID change | New container ID on `start` or during log collection | `deployments` | `informational` | N/A (notifies right away) |
| Log batch | Sensitive path probe (`/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`, `/admin`, `/actuator`, `/.aws/credentials`, `/config.yaml`) | `suspicious_activity` | `critical` if HTTP 2xx, else `warning` | Manual |
| Log batch | Traceback, unhandled exception, fatal error, or panic | `application_errors` | `critical` | Manual |
| Log batch | Background task/job failure or retry exhaustion | `application_errors` | `warning` | Manual |
| Log batch | HTTP 5xx count >= `RULE_5XX_THRESHOLD` | `application_errors` | `critical` | Manual |
| Log batch | HTTP 404 count >= `RULE_404_THRESHOLD` | `suspicious_activity` | `warning` | Manual |
| Log batch | Validation/400/422 count >= `RULE_VALIDATION_THRESHOLD` | `application_errors` | `warning` | Manual |
| Log batch | Auth failure/401 count >= `RULE_AUTH_FAIL_THRESHOLD` | `suspicious_activity` | `warning` | Manual |
| Host resources | Root `/` disk >= `RULE_DISK_PERCENT_THRESHOLD` (`>= 95%` critical) | `resources` | `warning` / `critical` | Yes, when below threshold |
| Host resources | Memory >= `RULE_MEMORY_PERCENT_THRESHOLD` (`>= 95%` critical) | `resources` | `warning` / `critical` | Yes, when below threshold |
| Collector status | SSH, Docker events, log fetch, or resource snapshot failure | `monitor_health` | `warning` | Yes, when check succeeds |

Docker `exec_*` events are ignored so interactive shells and healthcheck exec commands do not create noise. Any log line matching a case-insensitive substring in `RULE_SUPPRESSIONS` is skipped before rules run.

### Grouping, cooldowns, and push deduplication

Open and acknowledged incidents group by `(environment, service, category, fingerprint)`:

- The first match opens the incident and queues a notification when severity is `critical` or `warning` (or when `force_notify=True` for deployments).
- Repeat matches increment `occurrence_count` and add a timeline entry. Another push only goes out if severity escalates to `critical`, or if `RULE_COOLDOWN_SECONDS` has passed, the incident is still `open`, and `occurrence_count % 5 == 0`.
- Outbox rows use `dedup_key = inc:<incident_id>:<transition>:<YYYY-MM-DDTHH:MM>` with `INSERT OR IGNORE`, which limits bursts to at most one notification per incident transition per minute.
- Temporary FCM errors retry up to 5 times with exponential backoff `min(300, 15 * 2^(attempts - 1))` seconds (15s, 30s, 60s, 120s). Permanent invalid tokens (`HTTP 400/404` with `UNREGISTERED` or `INVALID_ARGUMENT`) mark the device `invalid_token` so future cycles skip it.

## Honest uptime and gap accounting

`AvailabilityCollector.compute_uptime_summary()` splits a reporting window into five non-overlapping buckets:

- `healthy_seconds`: probes returning HTTP 2xx or 3xx outside maintenance windows.
- `unplanned_down_seconds`: confirmed or unconfirmed `app_failure` or `timeout` slices while local network connectivity works.
- `maintenance_seconds`: slices inside configured `maintenance_windows`.
- `local_network_uncertain_seconds`: failed probes where `local_net_check()` reported local network loss. These never fire outage alerts or count as server downtime.
- `unknown_seconds`: gaps wider than `2.5 * expected_interval_seconds` (for example, when the monitor host was powered off).

Observed uptime is `healthy_seconds / (healthy_seconds + unplanned_down_seconds)`, reported alongside `coverage_pct` and `sampling_uncertainty_seconds` so daily summaries never pretend an unmonitored gap was 100% uptime.

For Docker events, `collect_docker_events()` marks `gap_detected = 1` in `collection_cursors` when output gets truncated, lines fail JSON parsing, or Docker returns 256 or more events (`DOCKER_EVENT_HISTORY_LIMIT`). Those gaps show up in the daily email report.

## Secret redaction boundary

`stackwatch.core.redactor.redact_text()` runs before saving normalized logs, incident titles, push bodies, and AI triage context. It strips ANSI escape codes and non-printable control bytes, replaces PEM private keys, `Authorization: Bearer` headers, standalone bearer tokens, credentials in URLs (`scheme://user:pass@host`), common `key=value` secret fields, JWTs, and common API token prefixes (`sk-`, `AIza`, `gh[pousr]_`, `AKIA`), and cuts oversized strings with an explicit `...[TRUNCATED]` marker.
