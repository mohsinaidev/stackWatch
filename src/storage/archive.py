from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from config.settings import Settings
from src.ai.investigator import ArchiveAISummarizer
from src.collectors.availability import AvailabilityCollector
from src.core.redactor import parse_utc_iso, redact_text, to_utc_iso, utc_now
from src.storage.db import Database, json_dumps

REVIEW_STATUS_DETERMINISTIC_ONLY = "deterministic_only"
REVIEW_STATUS_AI_REVIEWED = "ai_reviewed"
REVIEW_STATUS_PENDING_CONFIRMATION = "pending_confirmation"
REVIEW_STATUS_APPROVED_WITHOUT_AI = "approved_without_ai"

ARCHIVE_NOTIFICATION_TITLE = "Archive review needs attention"
ARCHIVE_NOTIFICATION_BODY = (
    "AI review is unavailable. Older raw logs are waiting for review. "
    "Open stackWatch to retry AI or confirm deletion."
)

_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX_RE = re.compile(r"\b[0-9a-f]{8,64}\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d+\b")
_DATE_STR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def normalize_error_signature(message: str) -> str:
    redacted, _ = redact_text(message, max_chars=240)
    normalized = _ISO_TS_RE.sub("<ts>", redacted)
    normalized = _UUID_RE.sub("<uuid>", normalized)
    normalized = _IPV4_RE.sub("<ip>", normalized)
    normalized = _HEX_RE.sub("<hex>", normalized)
    normalized = _NUM_RE.sub("<num>", normalized)
    normalized = " ".join(normalized.split())
    return normalized[:180]


def _utc_day_bounds(date_str: str) -> tuple[datetime, datetime]:
    day = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=UTC)
    return day, day + timedelta(days=1)


def _deserialize_batch_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "batch_key": str(row["batch_key"]),
        "environment": str(row["environment"]),
        "period_start_utc": str(row["period_start_utc"]),
        "period_end_utc": str(row["period_end_utc"]),
        "services": json.loads(row["services_json"]) if row.get("services_json") else [],
        "facts": json.loads(row["facts_json"]) if row.get("facts_json") else {},
        "examples": json.loads(row["examples_json"]) if row.get("examples_json") else [],
        "ai_review": json.loads(row["ai_review_json"]) if row.get("ai_review_json") else None,
        "ai_provider": row.get("ai_provider"),
        "ai_error_class": row.get("ai_error_class"),
        "ai_error_detail": row.get("ai_error_detail"),
        "ai_attempts": int(row.get("ai_attempts") or 0),
        "last_ai_attempt_at": row.get("last_ai_attempt_at"),
        "review_status": str(row["review_status"]),
        "hold_until_utc": row.get("hold_until_utc"),
        "notification_sent_at": row.get("notification_sent_at"),
        "approved_without_ai_at": row.get("approved_without_ai_at"),
        "raw_deleted": row.get("raw_deleted_at") is not None,
        "raw_deleted_at": row.get("raw_deleted_at"),
        "deleted_counts": json.loads(row["deleted_counts_json"]) if row.get("deleted_counts_json") else {},
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


class RetentionArchiveService:
    """Manages 3-day hot retention, permanent deterministic archives, optional AI review, and safe deletion."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        availability: AvailabilityCollector,
        summarizer: ArchiveAISummarizer | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.availability = availability
        self.summarizer = summarizer or ArchiveAISummarizer(settings)
        self.clock = clock

    def is_storage_pressure_active(self) -> bool:
        return self.db.state_bytes() >= self.settings.max_state_bytes

    def storage_status(self) -> dict[str, Any]:
        state_bytes = self.db.state_bytes()
        storage_pressure = state_bytes >= self.settings.max_state_bytes
        pending_row = self.db.fetch_one(
            """
            SELECT COUNT(*) AS cnt FROM archive_batches
            WHERE review_status = ? AND raw_deleted_at IS NULL
            """,
            (REVIEW_STATUS_PENDING_CONFIRMATION,),
        )
        total_row = self.db.fetch_one("SELECT COUNT(*) AS cnt FROM archive_batches")
        return {
            "state_bytes": state_bytes,
            "max_state_bytes": self.settings.max_state_bytes,
            "retention_days": self.settings.retention_days,
            "storage_pressure": storage_pressure,
            "raw_log_persistence_paused": storage_pressure,
            "pending_confirmation_count": int(pending_row["cnt"] if pending_row else 0),
            "total_archives": int(total_row["cnt"] if total_row else 0),
        }

    def list_batches(
        self,
        *,
        environment: str | None = None,
        review_status: str | None = None,
        pending_only: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if environment:
            clauses.append("environment = ?")
            params.append(environment)
        if pending_only:
            clauses.append("review_status = ? AND raw_deleted_at IS NULL")
            params.append(REVIEW_STATUS_PENDING_CONFIRMATION)
        elif review_status:
            clauses.append("review_status = ?")
            params.append(review_status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(200, max(1, limit)))
        rows = self.db.fetch_all(
            f"""
            SELECT * FROM archive_batches
            {where_sql}
            ORDER BY period_start_utc DESC, id DESC
            LIMIT ?
            """,
            tuple(params),
        )
        return [_deserialize_batch_row(row) for row in rows]

    def get_batch(self, batch_id: int) -> dict[str, Any] | None:
        row = self.db.fetch_one("SELECT * FROM archive_batches WHERE id = ?", (batch_id,))
        return _deserialize_batch_row(row) if row is not None else None

    def find_expired_day_keys(self, now: datetime | None = None) -> list[tuple[str, str]]:
        reference_time = (now or self.clock()).astimezone(UTC)
        cutoff_dt = reference_time - timedelta(days=self.settings.retention_days)
        cutoff_day_start = datetime(cutoff_dt.year, cutoff_dt.month, cutoff_dt.day, tzinfo=UTC)
        cutoff_iso = to_utc_iso(cutoff_day_start)

        candidates: set[tuple[str, str]] = set()
        queries = (
            (
                """
                SELECT DISTINCT environment, substr(observed_at, 1, 10) AS day_str
                FROM availability_observations
                WHERE observed_at < ?
                """,
                (cutoff_iso,),
            ),
            (
                """
                SELECT DISTINCT environment, substr(observed_at, 1, 10) AS day_str
                FROM normalized_events
                WHERE observed_at < ?
                """,
                (cutoff_iso,),
            ),
            (
                """
                SELECT DISTINCT environment, substr(observed_at, 1, 10) AS day_str
                FROM docker_events
                WHERE observed_at < ?
                """,
                (cutoff_iso,),
            ),
            (
                """
                SELECT DISTINCT environment, substr(resolved_at, 1, 10) AS day_str
                FROM incidents
                WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?
                """,
                (cutoff_iso,),
            ),
        )
        for sql, params in queries:
            for row in self.db.fetch_all(sql, params):
                env_name = str(row["environment"])
                day_str = str(row["day_str"] or "")
                if env_name and _DATE_STR_RE.match(day_str):
                    candidates.add((env_name, day_str))
        return sorted(candidates, key=lambda item: (item[1], item[0]))

    def ensure_deterministic_archive(self, environment: str, date_str: str) -> dict[str, Any]:
        batch_key = f"{environment}:{date_str}"
        existing = self.db.fetch_one("SELECT * FROM archive_batches WHERE batch_key = ?", (batch_key,))
        if existing is not None:
            return _deserialize_batch_row(existing)

        period_start, period_end = _utc_day_bounds(date_str)
        start_iso = to_utc_iso(period_start)
        end_iso = to_utc_iso(period_end)

        services, facts, examples = self._compute_deterministic_facts(
            environment=environment,
            period_start=period_start,
            period_end=period_end,
        )
        now_iso = to_utc_iso(self.clock())
        with self.db.transaction() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO archive_batches(
                    batch_key, environment, period_start_utc, period_end_utc,
                    services_json, facts_json, examples_json,
                    review_status, deleted_counts_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)
                """,
                (
                    batch_key,
                    environment,
                    start_iso,
                    end_iso,
                    json_dumps(services),
                    json_dumps(facts),
                    json_dumps(examples),
                    REVIEW_STATUS_DETERMINISTIC_ONLY,
                    now_iso,
                    now_iso,
                ),
            )
            row = connection.execute(
                "SELECT * FROM archive_batches WHERE batch_key = ?",
                (batch_key,),
            ).fetchone()
        assert row is not None
        return _deserialize_batch_row(dict(row))

    def _compute_deterministic_facts(
        self,
        *,
        environment: str,
        period_start: datetime,
        period_end: datetime,
    ) -> tuple[list[str], dict[str, Any], list[dict[str, Any]]]:
        start_iso = to_utc_iso(period_start)
        end_iso = to_utc_iso(period_end)

        uptime_summary = self.availability.compute_uptime_summary(
            environment,
            period_start=period_start,
            period_end=period_end,
            expected_interval_seconds=self.settings.http_check_interval_seconds,
            confirm_threshold=self.settings.http_failure_confirm_threshold,
            include_archives=False,
        )

        incidents = self.db.fetch_all(
            """
            SELECT * FROM incidents
            WHERE environment = ?
              AND (
                (resolved_at IS NOT NULL AND resolved_at >= ? AND resolved_at < ?)
                OR (last_seen_at >= ? AND first_seen_at < ?)
              )
            ORDER BY last_seen_at DESC, id DESC
            """,
            (environment, start_iso, end_iso, start_iso, end_iso),
        )
        docker_events = self.db.fetch_all(
            """
            SELECT service, action, exit_code, oom_killed, observed_at, raw_excerpt
            FROM docker_events
            WHERE environment = ? AND observed_at >= ? AND observed_at < ?
            ORDER BY observed_at ASC, id ASC
            """,
            (environment, start_iso, end_iso),
        )
        normalized_events = self.db.fetch_all(
            """
            SELECT service, source, event_type, severity, observed_at, message
            FROM normalized_events
            WHERE environment = ? AND observed_at >= ? AND observed_at < ?
            ORDER BY observed_at ASC, id ASC
            """,
            (environment, start_iso, end_iso),
        )
        deployments = self.db.fetch_all(
            """
            SELECT service, image_digest, image_tag, outcome, observed_at
            FROM deployments
            WHERE environment = ? AND observed_at >= ? AND observed_at < ?
            ORDER BY observed_at ASC, id ASC
            """,
            (environment, start_iso, end_iso),
        )
        gaps = self.db.fetch_all(
            """
            SELECT source_key, service, gap_reason, updated_at
            FROM collection_cursors
            WHERE environment = ? AND gap_detected = 1
            ORDER BY source_key ASC
            """,
            (environment,),
        )

        services_set: set[str] = set()
        incidents_by_category: dict[str, int] = {}
        incidents_by_severity: dict[str, int] = {}
        resolved_count = 0
        open_count = 0
        total_occurrences = 0
        disk_peak: int | None = None
        mem_peak: int | None = None
        top_incidents: list[dict[str, Any]] = []

        for incident in incidents:
            svc = str(incident["service"])
            if svc:
                services_set.add(svc)
            category = str(incident["category"])
            severity = str(incident["severity"])
            incidents_by_category[category] = incidents_by_category.get(category, 0) + 1
            incidents_by_severity[severity] = incidents_by_severity.get(severity, 0) + 1
            total_occurrences += int(incident["occurrence_count"] or 1)
            if incident["status"] == "resolved":
                resolved_count += 1
            else:
                open_count += 1

            try:
                evidence = json.loads(incident["evidence_json"]) if incident.get("evidence_json") else {}
            except json.JSONDecodeError:
                evidence = {}
            if isinstance(evidence, dict):
                raw_disk = evidence.get("disk_percent")
                raw_mem = evidence.get("mem_percent")
                if isinstance(raw_disk, (int, float)):
                    disk_peak = max(disk_peak, int(raw_disk)) if disk_peak is not None else int(raw_disk)
                if isinstance(raw_mem, (int, float)):
                    mem_peak = max(mem_peak, int(raw_mem)) if mem_peak is not None else int(raw_mem)

            if len(top_incidents) < 12:
                safe_title, _ = redact_text(str(incident["title"]), max_chars=200)
                top_incidents.append(
                    {
                        "service": svc,
                        "category": category,
                        "severity": severity,
                        "status": str(incident["status"]),
                        "title": safe_title,
                        "occurrence_count": int(incident["occurrence_count"] or 1),
                    }
                )

        docker_by_action: dict[str, int] = {}
        oom_events = 0
        for d_event in docker_events:
            svc = str(d_event["service"] or "")
            if svc:
                services_set.add(svc)
            action = str(d_event["action"] or "unknown").lower()
            docker_by_action[action] = docker_by_action.get(action, 0) + 1
            if int(d_event["oom_killed"] or 0) == 1 or action == "oom":
                oom_events += 1

        error_groups_map: dict[tuple[str, str], dict[str, Any]] = {}
        log_severity_counts: dict[str, int] = {}
        for event in normalized_events:
            svc = str(event["service"] or "")
            if svc:
                services_set.add(svc)
            severity = str(event["severity"] or "informational").lower()
            log_severity_counts[severity] = log_severity_counts.get(severity, 0) + 1
            signature = normalize_error_signature(str(event["message"] or ""))
            key = (svc, signature)
            entry = error_groups_map.get(key)
            if entry is None:
                safe_sample, _ = redact_text(str(event["message"] or ""), max_chars=240)
                error_groups_map[key] = {
                    "service": svc,
                    "severity": severity,
                    "signature": signature,
                    "count": 1,
                    "first_seen_at": str(event["observed_at"]),
                    "last_seen_at": str(event["observed_at"]),
                    "sample": safe_sample,
                }
            else:
                entry["count"] = int(entry["count"]) + 1
                entry["last_seen_at"] = str(event["observed_at"])

        ranked_groups = sorted(
            error_groups_map.values(),
            key=lambda item: (
                0 if item["severity"] == "critical" else (1 if item["severity"] == "warning" else 2),
                -int(item["count"]),
                item["service"],
            ),
        )
        top_error_groups = [
            {
                "service": group["service"],
                "severity": group["severity"],
                "signature": group["signature"],
                "count": group["count"],
                "first_seen_at": group["first_seen_at"],
                "last_seen_at": group["last_seen_at"],
            }
            for group in ranked_groups[:15]
        ]
        redacted_examples = [
            {
                "service": group["service"],
                "severity": group["severity"],
                "count": group["count"],
                "sample": group["sample"],
            }
            for group in ranked_groups[:6]
        ]

        deployment_refs: list[dict[str, Any]] = []
        for deployment in deployments:
            svc = str(deployment["service"] or "")
            if svc:
                services_set.add(svc)
            if len(deployment_refs) < 10:
                deployment_refs.append(
                    {
                        "service": svc,
                        "outcome": str(deployment["outcome"]),
                        "image_ref": str(deployment["image_digest"] or deployment["image_tag"] or "n/a"),
                        "observed_at": str(deployment["observed_at"]),
                    }
                )

        monitoring_gaps = [
            {
                "source_key": str(gap["source_key"]),
                "service": str(gap["service"]),
                "gap_reason": str(gap["gap_reason"] or "gap_recorded"),
            }
            for gap in gaps[:10]
        ]

        facts: dict[str, Any] = {
            "environment": environment,
            "period_start_utc": start_iso,
            "period_end_utc": end_iso,
            "uptime": {
                "observed_uptime_pct": uptime_summary["observed_uptime_pct"],
                "coverage_pct": uptime_summary["coverage_pct"],
                "total_seconds": uptime_summary["total_seconds"],
                "healthy_seconds": uptime_summary["healthy_seconds"],
                "unplanned_down_seconds": uptime_summary["unplanned_down_seconds"],
                "maintenance_seconds": uptime_summary["maintenance_seconds"],
                "local_network_uncertain_seconds": uptime_summary["local_network_uncertain_seconds"],
                "unknown_seconds": uptime_summary["unknown_seconds"],
                "observation_count": uptime_summary["observation_count"],
                "outage_count": len(uptime_summary["outage_intervals"]),
                "outage_intervals": uptime_summary["outage_intervals"][:20],
            },
            "incidents": {
                "total": len(incidents),
                "resolved_recoveries": resolved_count,
                "still_open": open_count,
                "total_occurrences": total_occurrences,
                "by_category": incidents_by_category,
                "by_severity": incidents_by_severity,
                "top_incidents": top_incidents,
            },
            "logs": {
                "total_lines": len(normalized_events),
                "by_severity": log_severity_counts,
                "unique_groups": len(error_groups_map),
                "error_groups": top_error_groups,
            },
            "docker_events": {
                "total": len(docker_events),
                "oom_events": oom_events,
                "by_action": docker_by_action,
            },
            "deployments": {
                "total": len(deployments),
                "records": deployment_refs,
            },
            "resource_peaks": {
                "disk_percent": disk_peak,
                "mem_percent": mem_peak,
            },
            "monitoring_gaps": monitoring_gaps,
        }
        return sorted(services_set), facts, redacted_examples

    def _enqueue_pending_review_notification(
        self,
        *,
        batch_key: str,
        environment: str,
        now_iso: str,
    ) -> None:
        dedup_key = f"archive_review:{batch_key}"
        self.db.execute(
            """
            INSERT OR IGNORE INTO outbox_notifications(
                dedup_key, incident_id, environment, category, severity,
                title, body, link_path, status, attempts, max_attempts,
                next_attempt_at, created_at, is_demo
            ) VALUES (?, NULL, ?, 'monitor_health', 'warning', ?, ?, '/', 'pending', 0, 5, ?, ?, 0)
            """,
            (
                dedup_key,
                environment,
                ARCHIVE_NOTIFICATION_TITLE,
                ARCHIVE_NOTIFICATION_BODY,
                now_iso,
                now_iso,
            ),
        )

    def _delete_batch_raw_data(self, batch: dict[str, Any], *, now_iso: str) -> dict[str, int]:
        if batch["raw_deleted"]:
            return dict(batch["deleted_counts"])
        deleted = self.db.delete_raw_period(
            batch["environment"],
            batch["period_start_utc"],
            batch["period_end_utc"],
        )
        self.db.execute(
            """
            UPDATE archive_batches
            SET raw_deleted_at = ?, deleted_counts_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (now_iso, json_dumps(deleted), now_iso, batch["id"]),
        )
        return deleted

    def _attempt_ai_review(self, batch: dict[str, Any], *, now: datetime) -> dict[str, Any]:
        now_iso = to_utc_iso(now)
        result = self.summarizer.summarize_batch(
            environment=batch["environment"],
            period_start_utc=batch["period_start_utc"],
            period_end_utc=batch["period_end_utc"],
            services=batch["services"],
            facts=batch["facts"],
            examples=batch["examples"],
        )
        new_attempts = int(batch["ai_attempts"]) + 1

        if result.ok and result.review is not None:
            self.db.execute(
                """
                UPDATE archive_batches
                SET ai_review_json = ?, ai_provider = ?, ai_error_class = NULL, ai_error_detail = NULL,
                    ai_attempts = ?, last_ai_attempt_at = ?, review_status = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    json_dumps(result.review),
                    result.provider,
                    new_attempts,
                    now_iso,
                    REVIEW_STATUS_AI_REVIEWED,
                    now_iso,
                    batch["id"],
                ),
            )
            refreshed = self.get_batch(batch["id"])
            assert refreshed is not None
            self._delete_batch_raw_data(refreshed, now_iso=now_iso)
            final_batch = self.get_batch(batch["id"])
            assert final_batch is not None
            return final_batch

        hold_until_iso = batch["hold_until_utc"] or to_utc_iso(
            now + timedelta(hours=self.settings.archive_grace_hours)
        )
        notification_sent_at = batch["notification_sent_at"]
        if notification_sent_at is None:
            self._enqueue_pending_review_notification(
                batch_key=batch["batch_key"],
                environment=batch["environment"],
                now_iso=now_iso,
            )
            notification_sent_at = now_iso

        self.db.execute(
            """
            UPDATE archive_batches
            SET ai_error_class = ?, ai_error_detail = ?, ai_attempts = ?, last_ai_attempt_at = ?,
                review_status = ?, hold_until_utc = ?, notification_sent_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                result.error_class or "cli_error",
                (result.error_detail or "AI review unavailable.")[:400],
                new_attempts,
                now_iso,
                REVIEW_STATUS_PENDING_CONFIRMATION,
                hold_until_iso,
                notification_sent_at,
                now_iso,
                batch["id"],
            ),
        )
        final_batch = self.get_batch(batch["id"])
        assert final_batch is not None
        return final_batch

    def run_retention_cycle(
        self,
        now: datetime | None = None,
        *,
        max_ai_calls: int = 2,
    ) -> dict[str, Any]:
        reference_time = (now or self.clock()).astimezone(UTC)
        now_iso = to_utc_iso(reference_time)

        created_keys: list[str] = []
        for environment, date_str in self.find_expired_day_keys(reference_time):
            batch_key = f"{environment}:{date_str}"
            already_exists = (
                self.db.fetch_one("SELECT id FROM archive_batches WHERE batch_key = ?", (batch_key,))
                is not None
            )
            self.ensure_deterministic_archive(environment, date_str)
            if not already_exists:
                created_keys.append(batch_key)

        open_rows = self.db.fetch_all(
            """
            SELECT * FROM archive_batches
            WHERE raw_deleted_at IS NULL
            ORDER BY period_start_utc ASC, id ASC
            """
        )

        deleted_batches: list[str] = []
        pending_confirmation: list[str] = []
        notifications_enqueued = 0
        ai_calls_made = 0

        for row in open_rows:
            batch = _deserialize_batch_row(row)
            status = batch["review_status"]

            if status in {REVIEW_STATUS_AI_REVIEWED, REVIEW_STATUS_APPROVED_WITHOUT_AI}:
                self._delete_batch_raw_data(batch, now_iso=now_iso)
                deleted_batches.append(batch["batch_key"])
                continue

            if not self.settings.archive_ai_enabled:
                self._delete_batch_raw_data(batch, now_iso=now_iso)
                deleted_batches.append(batch["batch_key"])
                continue

            if status == REVIEW_STATUS_PENDING_CONFIRMATION:
                retry_due = False
                if int(batch["ai_attempts"]) < self.settings.archive_ai_max_retries:
                    last_attempt = batch["last_ai_attempt_at"]
                    if last_attempt is None:
                        retry_due = True
                    else:
                        elapsed = (reference_time - parse_utc_iso(last_attempt)).total_seconds()
                        retry_due = elapsed >= self.settings.archive_ai_retry_interval_seconds

                if retry_due and ai_calls_made < max_ai_calls:
                    ai_calls_made += 1
                    updated = self._attempt_ai_review(batch, now=reference_time)
                    if updated["raw_deleted"]:
                        deleted_batches.append(updated["batch_key"])
                    else:
                        pending_confirmation.append(updated["batch_key"])
                else:
                    pending_confirmation.append(batch["batch_key"])
                continue

            # Deterministic batch ready for initial AI review
            if ai_calls_made < max_ai_calls:
                had_notification = batch["notification_sent_at"] is not None
                ai_calls_made += 1
                updated = self._attempt_ai_review(batch, now=reference_time)
                if updated["raw_deleted"]:
                    deleted_batches.append(updated["batch_key"])
                else:
                    pending_confirmation.append(updated["batch_key"])
                    if not had_notification and updated["notification_sent_at"] is not None:
                        notifications_enqueued += 1

        return {
            "archives_created": len(created_keys),
            "deleted_batches": deleted_batches,
            "pending_confirmation": pending_confirmation,
            "ai_calls_made": ai_calls_made,
            "notifications_enqueued": notifications_enqueued,
            "storage_pressure": self.is_storage_pressure_active(),
        }

    def retry_ai_review(self, batch_id: int) -> dict[str, Any] | None:
        batch = self.get_batch(batch_id)
        if batch is None:
            return None
        return self._attempt_ai_review(batch, now=self.clock().astimezone(UTC))

    def approve_deletion_without_ai(self, batch_id: int) -> dict[str, Any] | None:
        batch = self.get_batch(batch_id)
        if batch is None:
            return None
        now_iso = to_utc_iso(self.clock())
        if batch["raw_deleted"]:
            return batch

        deleted = self.db.delete_raw_period(
            batch["environment"],
            batch["period_start_utc"],
            batch["period_end_utc"],
        )
        self.db.execute(
            """
            UPDATE archive_batches
            SET review_status = ?, approved_without_ai_at = ?, raw_deleted_at = ?,
                deleted_counts_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                REVIEW_STATUS_APPROVED_WITHOUT_AI,
                now_iso,
                now_iso,
                json_dumps(deleted),
                now_iso,
                batch["id"],
            ),
        )
        return self.get_batch(batch["id"])
