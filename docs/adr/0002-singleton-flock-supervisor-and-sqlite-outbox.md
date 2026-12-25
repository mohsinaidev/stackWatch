# ADR 0002: Single Gunicorn `gthread` worker with OS `flock` lock and SQLite WAL outbox

- Status: Accepted
- Scope: `gunicorn.conf.py`, `src/stackwatch/monitoring/supervisor.py`, `src/stackwatch/storage/db.py`

## Context

When a monitoring tool runs multiple workers or overlapping cron jobs, SSH and Docker polls collide, log cursors move out of order, and outages trigger duplicate alerts. At the same time, running Redis, Celery, or a full Grafana and Prometheus stack adds way more setup and upkeep than a single owner needs just to catch server crashes and send mobile notifications.

## Decision

Run one Gunicorn `gthread` worker (`workers = 1`, `threads = 4`) that starts `MonitoringSupervisor` in `post_worker_init` and stops it in `worker_exit`, backed by three safeguards:

1. `ProcessLock` takes a non-blocking exclusive OS advisory lock (`fcntl.flock(..., LOCK_EX | LOCK_NB)`) on `state/supervisor.lock` (`0600`). Any second instance fails immediately with `LockAcquisitionError`.
2. An in-process `_cycle_lock` prevents overlapping `run_once()` cycles.
3. SQLite runs in `WAL` mode with `busy_timeout = 5000` and `BEGIN IMMEDIATE` write transactions. `RuleEngine` writes incidents and `outbox_notifications` rows in the same transaction, and `PushDeliveryService` drains pending rows with deduplication keys and exponential backoff.

## Consequences

- Deployment needs one Python process and one SQLite file, with no external queue, broker, or database server.
- If the process crashes, the OS kernel releases `flock` automatically so systemd can restart stackWatch cleanly without removing a stale lockfile by hand.
- Alert records survive brief FCM or network hiccups because pending pushes wait safely in `outbox_notifications`.
- Horizontal scaling across multiple hosts or Gunicorn workers is out of scope by design.
