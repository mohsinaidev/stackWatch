# ADR 0005: Three-day raw retention, permanent deterministic archives, and optional AI review

- Status: Accepted
- Scope: `src/storage/db.py`, `src/storage/archive.py`, `src/monitoring/supervisor.py`, `src/collectors/docker_logs.py`, `src/collectors/availability.py`, `src/ai/investigator.py`, `src/monitoring/api/v1/views/archive.py`, `src/monitoring/api/v1/serializers/archive.py`, `config/settings.py`, `templates/home.html`

## Context

stackWatch currently retains raw observations, log lines, Docker events, and resolved incidents for `RETENTION_DAYS` (30 days by default) and deletes expired rows unconditionally at the end of each supervisor cycle in `Database.prune_retention()`. Three problems motivate a tiered retention design:

1. Unconditional pruning discards historical trends and past incident context once rows age out, including AI triage rows in `llm_investigations`, which are deleted automatically through `ON DELETE CASCADE` when their parent resolved incident is pruned.
2. Keeping 30 days of verbose raw logs (`normalized_events`) leaves the database exposed to rapid disk growth on noisy services because `MAX_STATE_BYTES` is parsed in `config/settings.py` but not enforced yet.
3. Retention is distinct from collection-time memory exhaustion. A single oversized SSH or Docker command can exhaust memory before retention ever runs, which is why `src/collectors/ssh.py` enforces streaming byte caps (`MAX_LOG_BYTES_PER_BATCH` for stdout, `MAX_STDERR_BYTES` for stderr) while reading subprocess pipes in 8 KiB chunks. Three-day raw retention addresses disk growth and historical signal preservation, not single-command RAM spikes.

## Decision

Adopt a two-tier storage model: a 72-hour hot raw window (`RETENTION_DAYS=3` by default) backed by an enforced byte ceiling (`MAX_STATE_BYTES`), and an independent permanent archive table (`archive_batches`) where code produces verified facts and optional local AI adds readable explanations.

### 1. Storage tiers and batch lifecycle

| Situation | Target behavior |
| --- | --- |
| Raw data is less than 72 hours old | Keep full raw rows (`availability_observations`, `normalized_events`, `docker_events`, resolved `incidents`) for live investigation. Enforce `MAX_STATE_BYTES` alongside the 72-hour window. |
| A completed period approaches expiry | Deterministically group repeated errors and compute verified statistics in code: incident counts, outage duration, recoveries, resource peaks, deployments, and monitoring gaps. |
| AI provider is available | Send only the bounded, redacted summary groups to the local AI CLI to generate readable explanations, keeping suspected causes labeled separately from observed facts. |
| Archive is validated and saved | Delete only the raw rows covered by that archived period. Retrying the job must be idempotent: it must not create duplicate archives or delete newer rows. |
| AI is unavailable (quota, auth, timeout, invalid output) | Save the deterministic factual summary anyway, keep the covered raw batch pending for review (with periodic AI retries), and send a push notification. |
| Owner approves deletion without AI review | Delete that specific raw batch and record in the archive that it contains verified facts without AI analysis. |
| Owner does not respond | Keep deletion pending rather than silently deleting unreviewed raw logs. If `MAX_STATE_BYTES` is reached, pause persisting raw `normalized_events` rows while continuing HTTP health probes, in-memory log-rule evaluation, and push alerts, and open a `monitor_health` warning. |

### 2. Independent permanent archive schema

Store archives in a standalone table (for example, `archive_batches`) with no cascading foreign keys to `incidents`, so deleting resolved incidents never erases archived history. Each record covers an explicit `(environment, period_start_utc, period_end_utc)` key with a unique constraint and stores:

- Environment, services, and covered UTC period.
- Verified incident statistics, outage intervals, uptime coverage, deployments, resource peaks, and collection gaps.
- A bounded set of redacted representative excerpts.
- AI explanation payload (observed facts separated from suspected causes), provider used, error classification if failed, and review status (`deterministic_only`, `ai_reviewed`, `pending_confirmation`, `approved_without_ai`).
- Raw deletion state (`raw_deleted_at`, deleted row counts) so cleanup can resume safely after a crash.

### 3. Provider failover, isolation, and confirmation security

1. **Ordered CLI failover:** Replace the single startup CLI selection in `src/ai/investigator.py` with an explicitly configured fallback order across local `codex` and `antigravity` (`agy`) CLIs, with bounded input size, bounded retries, and distinct failure classification (quota exhaustion, authentication failure, timeout, invalid schema).
2. **No operational tools for archiving:** The archive summarizer receives only pre-computed, redacted JSON summaries. It has no SSH access, no diagnostic tool calls, and no file-write permissions.
3. **Private-app confirmation boundary:** When AI review cannot complete, stackWatch queues a deduplicated FCM push notification:
   > **Archive review needs attention**
   > AI review is unavailable. Older raw logs are waiting for review. Open stackWatch to retry AI or confirm deletion.
   Receiving the push notification outside the private network is expected, but confirming deletion must require an authenticated session against the private stackWatch app. Push delivery or receipt must never authorize deletion.

## Implementation notes and operational trade-offs

- **Archive-gated pruning:** `MonitoringSupervisor._run_cycle()` runs `RetentionArchiveService.run_retention_cycle()` when `ARCHIVE_ENABLED=true`, so raw rows are never deleted before a validated archive covers them, while open incidents continue to be spared. `Database.prune_retention()` remains as the fallback when `ARCHIVE_ENABLED=false`.
- **7-day uptime stitching:** `AvailabilityCollector.compute_uptime_summary()` combines deleted archived periods from `archive_batches` with hot rows from `availability_observations`, so `GET /api/v1/monitoring/uptime?hours=168` stays accurate even with 3-day raw retention.
- **Authenticated review endpoints and UI:** `GET /api/v1/monitoring/archives`, `GET /api/v1/monitoring/archives/<id>`, `POST /api/v1/monitoring/archives/<id>/retry-ai`, and `POST /api/v1/monitoring/archives/<id>/confirm-delete` (all authenticated, mutations CSRF-protected) power the private `Archive Review` panel on `/` when batches are pending or storage pressure is active.
- **RAM and supervisor-loop budget:** As documented in `docs/ram-sizing.md`, `agy` and `codex` CLIs spike ~150 to 400+ MiB transiently, exceeding the 256 MiB Colima container cap. `run_retention_cycle()` runs after urgent alert pushes and bounds AI calls per cycle (`max_ai_calls=2`). Size memory accordingly when enabling `ARCHIVE_AI_ENABLED=true`.
- **SQLite reclamation and backups:** `Database` enables `PRAGMA auto_vacuum = INCREMENTAL` and runs `PRAGMA incremental_vacuum(64)` after deleting each raw batch. Because `archive_batches` is intended to be kept long term, operators still need periodic backups and size monitoring; summaries preserve history but cannot answer every forensic question that raw logs could.
