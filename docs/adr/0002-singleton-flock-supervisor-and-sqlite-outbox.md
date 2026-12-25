# ADR 0002: One Gunicorn `gthread` worker with an `flock` lock and a SQLite outbox

- Status: Accepted
- Scope: `gunicorn.conf.py`, `src/stackwatch/monitoring/supervisor.py`, `src/stackwatch/storage/db.py`

## Context

If two copies of the monitoring loop run at once (several workers, or cron jobs that overlap), their SSH and Docker polls race, log cursors move out of order, and a single outage produces duplicate alerts. Redis plus Celery, or a Prometheus and Grafana stack, would solve coordination but are a lot to run for one owner who wants crash alerts on a phone.

## Decision

Run one Gunicorn `gthread` worker (`workers = 1`, `threads = 4`). It starts `MonitoringSupervisor` in `post_worker_init` and stops it in `worker_exit`. Three things keep it consistent:

1. `ProcessLock` takes a non-blocking exclusive `flock` (`LOCK_EX | LOCK_NB`) on `state/supervisor.lock` (`0600`). A second supervisor with the same state directory on the same host fails at once with `LockAcquisitionError`.
2. An in-process `_cycle_lock` prevents re-entrant `run_once()` calls.
3. SQLite runs in WAL mode with `busy_timeout = 5000`, and writes use `BEGIN IMMEDIATE`. Each incident change writes the incident, its timeline row, and its outbox row in one transaction. `PushDeliveryService` then sends pending rows, deduplicated by key, with exponential backoff.

## Consequences

- Running it takes a Gunicorn master, one worker, and a local SQLite database. There is no broker, queue, or database server.
- If the process crashes, the kernel drops the `flock`, so systemd can restart it without anyone deleting a stale lock file.
- Pushes that fail because of a short FCM or network problem stay in `outbox_notifications` and are retried.
- The lock only works on one host with a local filesystem. Running across hosts, or on a network filesystem where `flock` is unreliable, is not supported.
- On shutdown the lock is released after a 5 second wait even if the supervisor thread is still in a long call. In practice the process exits right after, but a new worker started in that window could overlap briefly.
- Optional AI triage runs on the same thread after pushes, so a slow CLI delays the next cycle. That is acceptable at this scale, and the triage timeout limits the delay.
