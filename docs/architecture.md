# Architecture

stackWatch is a small Python service that runs on one host. It watches local Docker Compose projects, or remote servers through read-only commands over OpenSSH, keeps its state in one SQLite database, and sends redacted alerts to registered devices through Firebase Cloud Messaging (FCM). An optional daily summary goes out over SMTP. Everything runs in one Gunicorn worker so a single owner can get mobile outage alerts without operating a separate metrics stack.

## Package layout

Top-level project configuration lives under `config/` (outside `src/`), and application code lives under `src/`:

| Package / module | What it does |
| --- | --- |
| `config.app` | Slim Flask application factory (`create_app`) wiring services, security middleware, and Blueprints |
| `config.extensions` | `ServiceContainer`, `RateLimiter`, and `build_services()` / `get_services()` helpers |
| `config.middleware` | `SecurityMiddleware`: trusted host/origin enforcement, stateless session loading, and CSP/security headers |
| `config.security` | `SessionCookieHelper`, `login_required`, `csrf_required`, and authenticated `MethodView` base classes |
| `config.settings` | `.env` loading, typed `Settings`, identifier regexes, trusted host and origin checks, and `validate_settings()` |
| `config.urls` | Single URL registry defining and mounting all web and JSON API Flask Blueprints |
| `config.wsgi` | Gunicorn entry point (`get_app()`), which loads `./.env` |
| `src.cli` | Local operator CLI (`hash-password`, `validate-config`, `enrollment`); makes no network calls |
| `src.core` | Core package: `models` (`BaseModel`, `UUIDModel`, `TimestampModel`, `Environment`), `auth`, `redactor`, `seed`, and `api.v1` (base, home, public views/serializers) |
| `src.accounts` | Accounts app: `models` (`User`, `Device`) and `api.v1` (auth, user, and device views/serializers) |
| `src.permissions` | Permissions app: `models` (`Role`) and `api.v1` (role and role-event views/serializers) |
| `src.notifications` | Notifications app: `models` (`Notification`), `services` (`fcm_token`, `firebase_client`, `notification`, `email_report`), and `api.v1` (notification, outbox, and report views/serializers) |
| `src.storage.db` | SQLite wrapper (WAL, `BEGIN IMMEDIATE`), schema setup, catalog seeding, and retention pruning |
| `src.collectors.ssh` | Builds and runs the eight read-only command templates over SSH or the local Docker CLI |
| `src.collectors.availability` | HTTP health probes and uptime math that accounts for gaps |
| `src.collectors.docker_logs` | Docker event snapshots with cursors, incremental Compose log reads, disk and memory parsing, deployment tracking |
| `src.monitoring` | Monitoring app: `models` (`Event`, `EventDefinition`, `RoleEvent`), `rules` (`RuleEngine`), `supervisor` (`MonitoringSupervisor`), and `api.v1` (event, incident, and uptime views/serializers) |
| `src.ai.investigator` | Optional triage through a local `agy` or `codex` CLI, run after pushes |

## Process and concurrency model

Container SSH uses a single explicitly selected read-only key-file mount instead
of an SSH-directory mount. Hostname/account/port and a public server-key pin come
from configuration. The collector generates a temporary known-hosts file and
passes `-F /dev/null`, `IdentityAgent=none`, forwarding restrictions and strict
host verification. No personal SSH config, other private keys or agent socket is
provided to the application container. Native filesystem access remains governed
by its OS service account. See [SSH isolation](ssh-isolation.md).

`gunicorn.conf.py` sets one `gthread` worker: `workers = 1`, `threads = 4`, `timeout = 60`, `graceful_timeout = 20`.

1. `create_app()` builds the Flask app and keeps the service objects in `app.extensions["stackwatch"]`.
2. Gunicorn's `post_worker_init(worker)` hook calls `supervisor.start()`.
3. `ProcessLock.acquire()` opens `state/supervisor.lock` (`0600`), takes `fcntl.flock(..., LOCK_EX | LOCK_NB)`, writes the PID, and fsyncs. A second supervisor using the same state directory on the same host fails at once with `LockAcquisitionError`. The lock does not coordinate across hosts or across different state directories.
4. A daemon thread named `stackwatch-supervisor` calls `run_once()`, then waits `min(HTTP_CHECK_INTERVAL_SECONDS, LOG_CHECK_INTERVAL_SECONDS)` seconds before the next call. Both settings have a minimum of 10, and the wait starts after the cycle ends, so the real period is cycle time plus the wait. A non-blocking `threading.Lock` (`_cycle_lock`) stops re-entrant calls to `run_once()`.
5. On shutdown, `worker_exit(server, worker)` sets `_stop_event`, waits up to 5 seconds for the thread, records a `stopped` heartbeat, and releases the lock, even if the thread is still inside a long SSH or AI call. If the process dies, the kernel drops the `flock` lock.

## Monitoring cycle

```mermaid
flowchart LR
    Sup["MonitoringSupervisor\n(single flock worker)"]
    Avail["AvailabilityCollector\n(HTTP probe)"]
    Docker["DockerAndLogCollector\n(SSH or local Docker)"]
    Rules["RuleEngine\n(grouping + cooldowns)"]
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
    Push -. "after this cycle's pushes" .-> AI
    AI --> DB
    Sup --> Report
    Report --> DB
```

Each `_run_cycle()` does the following, environment by environment:

1. Probe the environment's `HEALTH_URL` (independently of SSH), store the result in `availability_observations`, and evaluate the availability rule.
2. If the environment has `SSH_HOST_ALIAS` or `transport = local`, run `docker_events_snapshot`, `compose_ps --all`, `compose_logs` for each configured service, and `host_resources`, and evaluate the matching rules as each result comes in. A failed step opens a `monitor_health` incident, which resolves when the step succeeds again.
3. Each incident upsert or resolve writes the incident, its timeline row, and any outbox row in its own `BEGIN IMMEDIATE` transaction.

After all environments:

4. `PushDeliveryService.process_pending_outbox()` sends up to 20 pending or retry-due outbox rows. This happens before AI triage, so the current cycle's alerts never wait on it.
5. If `LLM_ENABLED=true`, triage runs for each open incident touched in this cycle, within per-incident and daily limits. It runs on the supervisor thread, one incident at a time, for up to `LLM_TIMEOUT_SECONDS` (45 by default) each, so a slow CLI delays the next cycle.
6. If the local time in `REPORT_TIMEZONE` is past `REPORT_SEND_TIME`, build yesterday's report (once per day) and send it when `EMAIL_ENABLED=true`.
7. Run `RetentionArchiveService.run_retention_cycle()` (when `ARCHIVE_ENABLED=true`) to archive completed UTC days older than `RETENTION_DAYS` (3 days by default) into `archive_batches` before deleting their raw rows, then deliver any newly queued archive review notifications and update `worker_heartbeats`. When SQLite state reaches `MAX_STATE_BYTES`, raw `normalized_events` persistence pauses while HTTP probes, in-memory log-rule checks, and push alerts continue.

## Persistence

`Database` opens SQLite with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000`, and chmods the main database file to `0600`. The `-wal` and `-shm` files follow the process umask, so run with a umask such as `077` (the sample systemd unit does). Writes use `BEGIN IMMEDIATE`, which avoids lock-upgrade deadlocks between Flask request threads and the supervisor. A writer that cannot get the lock within 5 seconds fails with "database is locked".

Owner login uses `.env` credentials and signed cookies, not domain `users` records.
There is no per-session table. With automatic enrollment enabled,
`src.accounts.services.enrollment.EnrollmentPolicy` maintains one `enrollment_policy`
row with a closed flag and session generation. Registration and closure share an
immediate transaction; closure/reopening invalidates cookies carrying an older
generation. The state persists across restarts. Middleware blocks non-loopback peers;
the native Gunicorn master watches the policy and gracefully rebinds to loopback,
with replacement workers waiting for the old supervisor lock. Only the local CLI
can explicitly reopen enrollment.

| Table | Purpose | Retention |
| --- | --- | --- |
| `devices` | FCM tokens (SHA-256 hash and raw value), environment and category scopes, status (`active`, `revoked`, `invalid_token`) | Never deleted; revoked and invalid rows keep their token |
| `enrollment_policy` | Optional single row with closed flag and session generation; initialized by `EnrollmentPolicy` | Kept across restarts |
| `collection_cursors` | Last timestamp, container ID, and gap flags per source (`docker_events:<env>`, `logs:<env>:<service>`) | Updated in place |
| `availability_observations` | Probe status, HTTP code, latency, error class, `local_network_ok` | Pruned after `RETENTION_DAYS` |
| `maintenance_windows` | Planned maintenance excluded from downtime | Kept |
| `docker_events` | Redacted container lifecycle events (action, exit code, OOM flag, image) | Pruned after `RETENTION_DAYS` |
| `normalized_events` | Redacted log lines with a SHA-256 `dedup_key` of `(env, service, timestamp, raw message)`; duplicates are skipped by lookup, not by a unique constraint | Pruned after `RETENTION_DAYS` |
| `incidents` | Grouped incidents with fingerprint, count, severity, and JSON evidence. Status is `open` or `resolved`; `acknowledged` exists in the schema but nothing sets it yet | Resolved rows pruned after `RETENTION_DAYS` |
| `incident_timeline` | Append-only history (`opened`, `grouped_occurrence`, `escalated`, `resolved`) | Deleted with its incident |
| `deployments` | Container replacements with image ref and `operator_confidence` | Kept (not populated in production yet, see below) |
| `outbox_notifications` | Push queue, unique on `dedup_key`, with attempt count and next retry time | Kept |
| `delivery_attempts` | Per-device FCM result: `provider_accepted`, `invalid_registration`, `retryable_error`, or `failed` | Deleted with its outbox row |
| `report_runs` | One daily report per `(report_date, timezone)`, enforced by `UNIQUE(report_run_key)` | Kept |
| `report_attempts` | SMTP attempts, Message-ID, final acceptance/error code, recipient counts and completion time; partial/unknown/pending outcomes remain explicit. Inbox receipt is unconfirmed | Deleted with its report |
| `worker_heartbeats` | PID, status, and last successful cycle for the supervisor | Updated in place |
| `llm_investigations` | Triage output, estimated token counts, tool steps, failures | Deleted with its incident |
| `archive_batches` | Independent permanent daily summaries (verified uptime/incident/log/resource facts, redacted examples, optional AI review, deletion audit) | Kept permanently |

## Alert rules

`RuleEngine` (`RULE_VERSION = "2.0.1"`) opens incidents in six categories: `availability`, `deployments`, `application_errors`, `suspicious_activity`, `resources`, and `monitor_health`. The seventh subscription category, `recovery`, is used for the notification sent when an incident resolves.

| Source | Condition | Category | Severity | Auto-resolves |
| --- | --- | --- | --- | --- |
| HTTP probe | Consecutive failures (excluding network-uncertain ones) >= `HTTP_FAILURE_CONFIRM_THRESHOLD` | `availability` | `critical` | Yes, on `up` |
| Docker event | `oom` or `oom_killed=true` | `resources` | `critical` | Yes, on `start` |
| Docker event | `unhealthy` | `availability` | `critical` | Yes, on `healthy` |
| Docker event | `die` with non-zero exit (`137`/`139` critical, others warning) | `availability` | `critical` / `warning` | Yes, on `start` |
| Docker event | `stop`, `kill`, or `restart` | `availability` | `warning` | `stop`/`kill` on `start` |
| Container ID change | Compose snapshot ID differs from the saved service ID | `deployments` | `informational` | No (always notifies) |
| Log batch | Probe of a sensitive path (`/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`, `/actuator`, `/.aws/credentials`, `/config.yaml`) | `suspicious_activity` | `critical` on HTTP 2xx, else `warning` | No |
| Log batch | Traceback, unhandled exception, fatal error, or panic | `application_errors` | `critical` | No |
| Log batch | Background job failure or retries exhausted | `application_errors` | `warning` | No |
| Log batch | HTTP 5xx count >= `RULE_5XX_THRESHOLD` | `application_errors` | `critical` | No |
| Log batch | HTTP 404 count >= `RULE_404_THRESHOLD` | `suspicious_activity` | `warning` | No |
| Log batch | Validation/400/422 count >= `RULE_VALIDATION_THRESHOLD` | `application_errors` | `warning` | No |
| Log batch | Auth failure/401 count >= `RULE_AUTH_FAIL_THRESHOLD` | `suspicious_activity` | `warning` | No |
| Host resources | Root `/` disk >= `RULE_DISK_PERCENT_THRESHOLD` (critical at 95%) | `resources` | `warning` / `critical` | Yes, below threshold |
| Host resources | Memory >= `RULE_MEMORY_PERCENT_THRESHOLD` (critical at 95%) | `resources` | `warning` / `critical` | Yes, below threshold |
| Collector status | SSH, Docker events, log fetch, or resource snapshot failure | `monitor_health` | `warning` | Yes, on success |

The sensitive-path rule checks the request path following an HTTP method in the
log line, excluding its query string. Filesystem paths elsewhere in a message,
such as django-environ's `/app/.env not found` startup message, do not trigger
this rule. These messages still participate in other applicable rules.

Requests to `/admin` and its subpaths do not trigger the sensitive-path rule by
themselves, including HTTP 2xx responses. They remain in collected logs and still
participate in authentication-failure, HTTP-error and other applicable rules. A
successful HTTP response alone does not establish unauthorized admin access.

Each cycle reads current container IDs from `compose_ps --all` (JSON arrays and JSON
Lines are supported), compares them with the service’s `logs:` cursor, and passes
them to log collection for persistence. A first observation establishes the
baseline without a deployment push. A replacement is recorded and notified even
when its lifecycle events were missed while offline. Restarting the same container
does not produce a deployment alert. Ambiguous services with multiple active
replicas are reported as a container-state collection issue and excluded from ID
comparison. Full IDs stay in evidence and incident fingerprints; phone descriptions
append `Container: <first-12-characters>` after the human explanation. Snapshot
changes show a container replacement, not verified deployment success or operator identity.

Docker `exec_*` events are ignored so that interactive shells and healthcheck execs do not create noise. Log lines containing any case-insensitive substring from `RULE_SUPPRESSIONS` are dropped before the rules run.

### Grouping, cooldowns, and retries

Mobile alert titles show the environment once, in lowercase (`[stage]` for the
internal `staging` environment). Descriptions use a redacted log excerpt or a
short explanation of the event. Alert, recovery, and test-push text does not add
dates or times; common ISO, Python logging, and access-log timestamps are removed
from excerpts in the mobile preview. Recovery titles describe the service as
recovered rather than repeating the original failure. Stored evidence, event
times and subscription environment values stay unchanged. Container identifiers
are shortened only for display, with space reserved within the 240-character push
body limit; recovery messages use the container that actually recovered.

Open incidents are grouped by `(environment, service, category, fingerprint)`.

- The first match opens the incident and queues a push if the severity is `critical` or `warning`, or if `force_notify=True` (deployments).
- Later matches increase `occurrence_count` and add a timeline row. Another push is sent only when severity escalates to `critical`, or when `RULE_COOLDOWN_SECONDS` has passed, the incident is still `open`, and `occurrence_count % 5 == 0`.
- Outbox rows use `dedup_key = inc:<incident_id>:<transition>:<YYYY-MM-DDTHH:MM>` with `INSERT OR IGNORE`, so one incident transition produces at most one outbox row per minute.
- HTTP 429/500/502/503/504 and network errors are retried with a delay of `min(300, 15 * 2^(attempts - 1))` seconds, up to 5 attempts in total (retries after 15, 30, 60, and 120 s), and the row is then marked `failed`. A retry re-sends to every subscribed device, including devices that accepted the earlier attempt, so a partial failure can produce duplicate pushes.
- HTTP 400/404 responses containing `UNREGISTERED` or `INVALID_ARGUMENT` mark the device `invalid_token`. FCM also uses `INVALID_ARGUMENT` for malformed payloads, so a payload bug could disable healthy devices; checking the error details would be safer.

## Uptime and gap accounting

`AvailabilityCollector.compute_uptime_summary()` splits a reporting window into five buckets that do not overlap:

- `healthy_seconds`: probes returning HTTP 2xx or 3xx outside maintenance windows.
- `unplanned_down_seconds`: `app_failure` or `timeout` probes while the local network check passes.
- `maintenance_seconds`: time inside `maintenance_windows`.
- `local_network_uncertain_seconds`: failed probes where `local_net_check()` reported that the monitor itself was offline. These do not raise outage alerts or count as downtime.
- `unknown_seconds`: for a gap between probes longer than `2.5 * expected_interval_seconds` (for example, the monitor was off), everything past the first interval. The first interval is credited to the previous probe's status.

Observed uptime is `healthy_seconds / (healthy_seconds + unplanned_down_seconds)`, reported with `coverage_pct` and `sampling_uncertainty_seconds`, so an unmonitored gap is not reported as uptime.

`create_app()` does not pass a `local_net_check` today, so it defaults to "network is fine". Until one is wired in, `local_network_uncertain_seconds` stays at zero, and if the monitor host loses its network, the failed probes count as downtime and can raise `availability` alerts.

### Recovering retained logs after a collection gap

The deployment assumes stable Wi-Fi for the monitor. Local network loss remains
an accepted observability limitation: the remote server may still be healthy,
HTTP samples cannot be recreated later, and default probes can misclassify that
gap as target downtime. Mobile data on the receiving phone is independent.

Log recovery uses the existing `collection_cursors` table without a schema change:

- A `logs:<environment>:<service>` checkpoint marks the end of the last completely
  processed window. First collection starts five minutes before observation.
- Each request uses `--since`, `--until`, and `--tail all`, spanning at most five
  minutes. At most four log requests per service run in one cycle.
- Failed commands and incomplete responses do not advance the checkpoint.
  Truncated windows are bisected, with their next upper bound persisted as
  `log_window:<environment>:<service>` for the next cycle or process restart.
- All redacted log inserts and that window’s checkpoint commit together. Overlap
  deduplication retains the source timestamp’s subsecond precision. A container
  replacement does not reset the saved time position.
- The log monitor-health incident stays open while catching up and resolves only
  when the current collection boundary has been reached. An overfull interval
  that cannot be subdivided stays flagged rather than skipping unread records.
- Recovery can only read logs Docker still exposes for the service. Rotation,
  removal of an old container, or unavailable logging drivers can make older logs
  irrecoverable. Storage-pressure mode still deliberately skips raw persistence
  while evaluating alerts; it is not a promise to retain those skipped rows.

### Durable Docker lifecycle history

When `<ENV>_EVENT_JOURNAL_PATH` is configured, `collect_docker_events()` imports the
host recorder’s journal instead of Docker’s bounded snapshot. The stdlib-only
`event_journal.py` recorder runs on the monitored host and writes sequence-numbered
records independently of the laptop. Its `read` mode opens SQLite read-only and
exports bounded batches. See [installation and limits](event-history.md).

`JournalReplay` validates source UUID, project, ordered sequences, flags and event
fields before opening a laptop write transaction. It deduplicates through
`normalized_events`, stores Docker lifecycle events and intermediate deployment
changes, and advances `docker_journal:<environment>` atomically. No laptop schema
change is needed. Ordered `start` events own `lifecycle:<environment>:<service>`
identities (separate keys per Compose replica); one-off jobs do not change those
identities. Current container snapshots cannot jump ahead of replay. A first
snapshot can seed a missing identity after replay is healthy/current. The first
observed identity is a baseline, not a deployment.

Recorder startup/restart, interrupted streams, source replacement and retention
overruns produce explicit history gaps. Imported gaps remain as normalized history
records and non-auto-resolving warning incidents, even after collection succeeds.
Collector health stays in warning while replay is incomplete or the recorder is
inactive. Storage pressure pauses imports without acknowledging unread records.
Raw event retention on the laptop and the recorder’s configurable row cap still
apply; lost disks and already discarded events cannot be reconstructed.

When no journal path is configured, collection retains the agentless Docker event
snapshot behavior. It sets `gap_detected = 1` on the cursor when output is truncated,
JSON parsing fails or 256 events are returned. Its latest-cycle flag can clear on
the next success; this mode does not provide durable offline event history.

## Secret redaction

`src.core.redactor.redact_text()` runs on normalized log lines, Docker event excerpts, incident titles, push bodies, and the AI triage context. It strips ANSI escapes and other control bytes; replaces PEM private keys, `Authorization: Bearer` headers, bare bearer tokens, URL credentials (`scheme://user:pass@host`), common `key=value` secret fields, JWTs, and common token prefixes (`sk-`, `AIza`, `gh[pousr]_`, `AKIA`); and truncates long strings with a `...[TRUNCATED]` marker.

It is pattern based, so it will miss secrets that do not match a known shape. The incident `evidence` JSON is stored as built by each rule, and some fields, such as the raw collector error text on `monitor_health` incidents, are not passed through the redactor.
