from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

from config.settings import Settings
from src.core.redactor import parse_utc_iso, redact_text, to_utc_iso, utc_now
from src.notifications.services.message import (
    append_container_id,
    clean_notification_text,
    format_notification_title,
    format_service_text,
    service_display_name,
)
from src.storage.db import Database, json_dumps

RULE_VERSION = "2.0.1"

SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:/\.env(?:\.[a-z0-9_-]+)?|/\.git(?:/config|/HEAD)?|/wp-login\.php|/phpmyadmin|"
    r"/actuator(?:/env|/heapdump)?|/\.aws/credentials|/config\.ya?ml)"
)
HTTP_REQUEST_RE = re.compile(
    r"\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT)\s+(?P<target>/[^\s\"']*)"
)
HTTP_STATUS_RE = re.compile(r"(?:\s|status[=:]\s*)([1-5]\d{2})\b")
TRACEBACK_RE = re.compile(r"(?i)(traceback \(most recent call last\)|unhandled exception|fatal error|panic:)")
BG_JOB_FAIL_RE = re.compile(
    r"(?i)(task failed|job failed|retry exhausted|max retries exceeded|worker crashed)"
)
AUTH_FAIL_RE = re.compile(r"(?i)(authentication failed|invalid password|failed login|unauthorized|401\b)")
VALIDATION_ERR_RE = re.compile(r"(?i)(validation error|unprocessable entity|\b422\b|\b400\b)")


class RuleEngine:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.clock = clock

    def is_suppressed(self, text: str) -> bool:
        lowered = text.lower()
        return any(pattern and pattern.lower() in lowered for pattern in self.settings.rule_suppressions)

    def evaluate_log_batch(
        self,
        environment: str,
        service: str,
        events: Sequence[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        incidents_touched: list[dict[str, Any]] = []
        count_5xx = 0
        count_404 = 0
        count_validation = 0
        count_auth_fail = 0
        sample_5xx: list[str] = []
        sample_auth: list[str] = []

        for event in events:
            message = str(event.get("message", ""))
            if self.is_suppressed(message):
                continue

            status_match = HTTP_STATUS_RE.search(message)
            status_code = int(status_match.group(1)) if status_match else None

            # Filesystem paths in startup messages are not evidence of an HTTP probe.
            request_match = HTTP_REQUEST_RE.search(message)
            request_path = request_match.group("target").partition("?")[0] if request_match else ""
            path_match = SENSITIVE_PATH_RE.search(request_path)
            if path_match:
                probe_path = path_match.group(0)
                succeeded = status_code is not None and 200 <= status_code < 300
                severity = "critical" if succeeded else "warning"
                title = (
                    f"Sensitive path probe returned HTTP {status_code}: {probe_path}"
                    if succeeded
                    else f"Suspicious path probe detected: {probe_path}"
                )
                incidents_touched.append(
                    self.upsert_incident(
                        environment=environment,
                        service=service,
                        category="suspicious_activity",
                        severity=severity,
                        fingerprint=f"suspicious_path:{probe_path.lower()}:{'200' if succeeded else 'other'}",
                        title=title,
                        evidence={"excerpt": message[:500], "http_status": status_code, "path": probe_path},
                        source_refs=[f"logs:{environment}:{service}"],
                    )
                )
                continue

            if TRACEBACK_RE.search(message):
                traceback_hash = hashlib.sha256(f"{service}:{message[:120]}".encode()).hexdigest()[:16]
                incidents_touched.append(
                    self.upsert_incident(
                        environment=environment,
                        service=service,
                        category="application_errors",
                        severity="critical",
                        fingerprint=f"traceback:{traceback_hash}",
                        title=f"Application exception in {service}",
                        evidence={"excerpt": message[:500]},
                        source_refs=[f"logs:{environment}:{service}"],
                    )
                )

            if BG_JOB_FAIL_RE.search(message):
                incidents_touched.append(
                    self.upsert_incident(
                        environment=environment,
                        service=service,
                        category="application_errors",
                        severity="warning",
                        fingerprint=f"bg_job_fail:{service}",
                        title=f"Background task failure in {service}",
                        evidence={"excerpt": message[:500]},
                        source_refs=[f"logs:{environment}:{service}"],
                    )
                )

            if status_code is not None and 500 <= status_code <= 599:
                count_5xx += 1
                if len(sample_5xx) < 3:
                    sample_5xx.append(message[:300])
            elif status_code == 404:
                count_404 += 1
            elif VALIDATION_ERR_RE.search(message):
                count_validation += 1

            if AUTH_FAIL_RE.search(message):
                count_auth_fail += 1
                if len(sample_auth) < 3:
                    sample_auth.append(message[:300])

        if count_5xx >= self.settings.rule_5xx_threshold:
            incidents_touched.append(
                self.upsert_incident(
                    environment=environment,
                    service=service,
                    category="application_errors",
                    severity="critical",
                    fingerprint=f"http_5xx_burst:{service}",
                    title=f"Repeated HTTP 5xx errors in {service} ({count_5xx} observed)",
                    evidence={"count": count_5xx, "samples": sample_5xx},
                    source_refs=[f"logs:{environment}:{service}"],
                )
            )
        if count_404 >= self.settings.rule_404_threshold:
            incidents_touched.append(
                self.upsert_incident(
                    environment=environment,
                    service=service,
                    category="suspicious_activity",
                    severity="warning",
                    fingerprint=f"http_404_spike:{service}",
                    title=f"Elevated HTTP 404 spike in {service} ({count_404} observed)",
                    description=f"HTTP 404 responses in the latest collected logs: {count_404}.",
                    evidence={"count": count_404},
                    source_refs=[f"logs:{environment}:{service}"],
                )
            )
        if count_validation >= self.settings.rule_validation_threshold:
            incidents_touched.append(
                self.upsert_incident(
                    environment=environment,
                    service=service,
                    category="application_errors",
                    severity="warning",
                    fingerprint=f"validation_spike:{service}",
                    title=f"Validation error spike in {service} ({count_validation} observed)",
                    description=f"Validation errors in the latest collected logs: {count_validation}.",
                    evidence={"count": count_validation},
                    source_refs=[f"logs:{environment}:{service}"],
                )
            )
        if count_auth_fail >= self.settings.rule_auth_fail_threshold:
            incidents_touched.append(
                self.upsert_incident(
                    environment=environment,
                    service=service,
                    category="suspicious_activity",
                    severity="warning",
                    fingerprint=f"auth_fail_burst:{service}",
                    title=f"Authentication failure burst in {service} ({count_auth_fail} observed)",
                    evidence={"count": count_auth_fail, "samples": sample_auth},
                    source_refs=[f"logs:{environment}:{service}"],
                )
            )
        return incidents_touched

    def evaluate_docker_event(self, event: dict[str, Any]) -> dict[str, Any] | None:
        action = str(event.get("action", "")).lower()
        if action.startswith("exec_"):
            return None
        service = str(event.get("service", "unknown"))
        environment = str(event.get("environment", "production"))
        is_oom_killed = bool(event.get("oom_killed"))
        exit_code = event.get("exit_code")

        if is_oom_killed or action == "oom":
            return self.upsert_incident(
                environment=environment,
                service=service,
                category="resources",
                severity="critical",
                fingerprint=f"docker_oom:{service}",
                title=f"Container {service} killed for out-of-memory (OOM)",
                description="Docker killed the container because it ran out of memory.",
                evidence=event,
                source_refs=[f"docker_events:{environment}"],
            )
        if "unhealthy" in action:
            return self.upsert_incident(
                environment=environment,
                service=service,
                category="availability",
                severity="critical",
                fingerprint=f"docker_unhealthy:{service}",
                title=f"Container {service} transitioned to unhealthy",
                description="The container is running, but its health check is failing.",
                evidence=event,
                source_refs=[f"docker_events:{environment}"],
            )
        if "healthy" in action and "unhealthy" not in action:
            return self.resolve_by_fingerprint(
                environment=environment,
                service=service,
                category="availability",
                fingerprint=f"docker_unhealthy:{service}",
                summary=f"Container {service} recovered to healthy.",
                notify_recovery=True,
                container_id=str(event.get("container_id", "")),
            )
        if action == "die" and exit_code not in (None, 0):
            severity = "critical" if exit_code in (137, 139) else "warning"
            return self.upsert_incident(
                environment=environment,
                service=service,
                category="availability",
                severity=severity,
                fingerprint=f"docker_die:{service}:{exit_code}",
                title=f"Container {service} exited with code {exit_code}",
                description=f"The container exited with an error (code {exit_code}).",
                evidence=event,
                source_refs=[f"docker_events:{environment}"],
            )
        if action in {"stop", "kill"}:
            return self.upsert_incident(
                environment=environment,
                service=service,
                category="availability",
                severity="warning",
                fingerprint=f"docker_stop:{service}",
                title=f"Container {service} stopped ({action})",
                description=f"Docker reported a {action} event for this container.",
                evidence=event,
                source_refs=[f"docker_events:{environment}"],
            )
        if action == "restart":
            return self.upsert_incident(
                environment=environment,
                service=service,
                category="availability",
                severity="warning",
                fingerprint=f"docker_restart:{service}",
                title=f"Container {service} restarted",
                description="Docker reported a container restart.",
                evidence=event,
                source_refs=[f"docker_events:{environment}"],
            )
        if action == "start":
            open_rows = self.db.fetch_all(
                """
                SELECT id FROM incidents
                WHERE environment = ? AND service = ? AND status IN ('open', 'acknowledged')
                  AND (
                    fingerprint IN (?, ?)
                    OR fingerprint LIKE ?
                  )
                ORDER BY id ASC
                """,
                (
                    environment,
                    service,
                    f"docker_stop:{service}",
                    f"docker_oom:{service}",
                    f"docker_die:{service}:%",
                ),
            )
            last_resolved: dict[str, Any] | None = None
            for row in open_rows:
                last_resolved = self.resolve_incident(
                    int(row["id"]),
                    summary=f"Container {service} started.",
                    notify_recovery=True,
                    container_id=str(event.get("container_id", "")),
                )
            return last_resolved
        return None

    def evaluate_deployment_change(
        self,
        *,
        environment: str,
        service: str,
        container_id: str,
        image_ref: str,
        reason: str,
    ) -> dict[str, Any]:
        fingerprint_id = container_id or image_ref
        return self.upsert_incident(
            environment=environment,
            service=service,
            category="deployments",
            severity="informational",
            fingerprint=f"deployment:{service}:{fingerprint_id}",
            title=f"Deployment / container change in {service}",
            description="A different container was detected for this service.",
            evidence={
                "container_id": container_id,
                "image_ref": image_ref,
                "reason": reason,
            },
            source_refs=[f"deployments:{environment}:{service}"],
            force_notify=True,
        )

    def evaluate_availability(
        self,
        *,
        environment: str,
        status: str,
        consecutive_failures: int,
        error_class: str | None,
        local_network_ok: bool,
    ) -> dict[str, Any] | None:
        fingerprint = f"http_availability:{environment}"
        if not local_network_ok or status == "network_uncertain":
            return None

        if status == "up":
            return self.resolve_by_fingerprint(
                environment=environment,
                service="backend",
                category="availability",
                fingerprint=fingerprint,
                summary="HTTP health check recovered.",
                notify_recovery=True,
            )

        if consecutive_failures >= self.settings.http_failure_confirm_threshold:
            return self.upsert_incident(
                environment=environment,
                service="backend",
                category="availability",
                severity="critical",
                fingerprint=fingerprint,
                title=f"Backend unreachable ({error_class or status})",
                description=f"The health check failed {consecutive_failures} times in a row.",
                evidence={
                    "status": status,
                    "error_class": error_class,
                    "consecutive_failures": consecutive_failures,
                },
                source_refs=[f"availability:{environment}"],
            )
        return None

    def evaluate_disk_usage(self, environment: str, disk_percent: int | None) -> dict[str, Any] | None:
        if disk_percent is None:
            return None
        fingerprint = f"disk_usage:{environment}"
        if disk_percent >= self.settings.rule_disk_percent_threshold:
            severity = "critical" if disk_percent >= 95 else "warning"
            return self.upsert_incident(
                environment=environment,
                service="host",
                category="resources",
                severity=severity,
                fingerprint=fingerprint,
                title=f"Root filesystem usage at {disk_percent}%",
                description=f"Disk usage has reached the {self.settings.rule_disk_percent_threshold}% alert threshold.",
                evidence={
                    "disk_percent": disk_percent,
                    "threshold": self.settings.rule_disk_percent_threshold,
                },
                source_refs=[f"resources:{environment}"],
            )
        return self.resolve_by_fingerprint(
            environment=environment,
            service="host",
            category="resources",
            fingerprint=fingerprint,
            summary=f"Disk usage returned below threshold ({disk_percent}%).",
            notify_recovery=True,
        )

    def evaluate_memory_usage(self, environment: str, mem_percent: int | None) -> dict[str, Any] | None:
        if mem_percent is None:
            return None
        fingerprint = f"memory_usage:{environment}"
        if mem_percent >= self.settings.rule_memory_percent_threshold:
            severity = "critical" if mem_percent >= 95 else "warning"
            return self.upsert_incident(
                environment=environment,
                service="host",
                category="resources",
                severity=severity,
                fingerprint=fingerprint,
                title=f"Host memory usage at {mem_percent}%",
                description=f"Memory usage has reached the {self.settings.rule_memory_percent_threshold}% alert threshold.",
                evidence={
                    "mem_percent": mem_percent,
                    "threshold": self.settings.rule_memory_percent_threshold,
                },
                source_refs=[f"resources:{environment}"],
            )
        return self.resolve_by_fingerprint(
            environment=environment,
            service="host",
            category="resources",
            fingerprint=fingerprint,
            summary=f"Memory usage returned below threshold ({mem_percent}%).",
            notify_recovery=True,
        )

    def evaluate_monitor_health(
        self,
        *,
        environment: str,
        component: str,
        ok: bool,
        error_detail: str = "",
    ) -> dict[str, Any] | None:
        fingerprint = f"monitor_health:{environment}:{component}"
        if not ok:
            return self.upsert_incident(
                environment=environment,
                service=component,
                category="monitor_health",
                severity="warning",
                fingerprint=fingerprint,
                title=f"Monitoring collection failed for {component}",
                description="The latest check failed. Monitoring data may be incomplete.",
                evidence={"component": component, "error": error_detail[:300]},
                source_refs=[f"monitor_health:{environment}"],
            )
        return self.resolve_by_fingerprint(
            environment=environment,
            service=component,
            category="monitor_health",
            fingerprint=fingerprint,
            summary=f"Monitoring collection recovered for {component}.",
            notify_recovery=True,
        )

    @staticmethod
    def _format_notification_body(service: str, evidence: dict[str, Any], description: str | None) -> str:
        excerpt = ""
        if isinstance(evidence.get("excerpt"), str) and evidence["excerpt"].strip():
            excerpt = evidence["excerpt"].strip()
        elif isinstance(evidence.get("samples"), list) and evidence["samples"]:
            excerpt = str(evidence["samples"][0]).strip()
        if excerpt:
            clean_excerpt = clean_notification_text(excerpt)
            if clean_excerpt:
                return append_container_id(
                    f"[{service_display_name(service)}] {clean_excerpt}",
                    str(evidence.get("container_id", "")),
                )
        return append_container_id(
            clean_notification_text(
                format_service_text(description or f"Check {service} for details.", service)
            ),
            str(evidence.get("container_id", "")),
        )

    def upsert_incident(
        self,
        *,
        environment: str,
        service: str,
        category: str,
        severity: str,
        fingerprint: str,
        title: str,
        evidence: dict[str, Any],
        source_refs: Sequence[str],
        force_notify: bool = False,
        description: str | None = None,
    ) -> dict[str, Any]:
        now = self.clock()
        now_iso = to_utc_iso(now)
        safe_title, _ = redact_text(title, max_chars=200)

        with self.db.transaction() as connection:
            existing = connection.execute(
                """
                SELECT * FROM incidents
                WHERE environment = ? AND service = ? AND category = ?
                  AND fingerprint = ? AND status IN ('open', 'acknowledged')
                ORDER BY id DESC LIMIT 1
                """,
                (environment, service, category, fingerprint),
            ).fetchone()

            should_notify = False
            transition = "opened"

            if existing is None:
                cursor = connection.execute(
                    """
                    INSERT INTO incidents(
                        environment, service, category, severity, fingerprint, title,
                        status, occurrence_count, first_seen_at, last_seen_at,
                        last_notified_at, rule_version, evidence_json, source_refs_json, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        environment,
                        service,
                        category,
                        severity,
                        fingerprint,
                        safe_title,
                        now_iso,
                        now_iso,
                        now_iso,
                        RULE_VERSION,
                        json_dumps(evidence),
                        json_dumps(list(source_refs)),
                    ),
                )
                assert cursor.lastrowid is not None
                incident_id = int(cursor.lastrowid)
                should_notify = True
                transition = "opened"
            else:
                incident_id = int(existing["id"])
                new_count = int(existing["occurrence_count"]) + 1
                escalated = existing["severity"] != "critical" and severity == "critical"
                last_notified = existing["last_notified_at"]
                cooldown_passed = True
                if last_notified:
                    cooldown_passed = (now - parse_utc_iso(last_notified)) >= timedelta(
                        seconds=self.settings.rule_cooldown_seconds
                    )
                should_notify = escalated or (
                    cooldown_passed and existing["status"] == "open" and new_count % 5 == 0
                )
                transition = "escalated" if escalated else "grouped_occurrence"
                connection.execute(
                    """
                    UPDATE incidents
                    SET occurrence_count = ?, last_seen_at = ?, severity = ?,
                        evidence_json = ?, last_notified_at = ?
                    WHERE id = ?
                    """,
                    (
                        new_count,
                        now_iso,
                        "critical" if escalated else existing["severity"],
                        json_dumps(evidence),
                        now_iso if should_notify else last_notified,
                        incident_id,
                    ),
                )

            connection.execute(
                """
                INSERT INTO incident_timeline(incident_id, event_at, transition, summary, details_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (incident_id, now_iso, transition, safe_title, json_dumps(evidence)),
            )

            if should_notify and (severity in {"critical", "warning"} or force_notify):
                dedup_bucket = now_iso[:16]
                dedup_key = f"inc:{incident_id}:{transition}:{dedup_bucket}"
                body = self._format_notification_body(service, evidence, description)
                connection.execute(
                    """
                    INSERT OR IGNORE INTO outbox_notifications(
                        dedup_key, incident_id, environment, category, severity,
                        title, body, link_path, status, attempts, max_attempts,
                        next_attempt_at, created_at, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, '/', 'pending', 0, 5, ?, ?, 0)
                    """,
                    (
                        dedup_key,
                        incident_id,
                        environment,
                        category,
                        severity,
                        format_notification_title(environment, safe_title, service=service),
                        body,
                        now_iso,
                        now_iso,
                    ),
                )

        row = self.db.fetch_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        return row or {}

    def resolve_incident(
        self,
        incident_id: int,
        summary: str = "Marked resolved.",
        *,
        notify_recovery: bool = False,
        container_id: str = "",
    ) -> dict[str, Any] | None:
        now_iso = to_utc_iso(self.clock())
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row or row["status"] == "resolved":
                return dict(row) if row else None
            connection.execute(
                "UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE id = ?",
                (now_iso, incident_id),
            )
            connection.execute(
                """
                INSERT INTO incident_timeline(incident_id, event_at, transition, summary, details_json)
                VALUES (?, ?, 'resolved', ?, ?)
                """,
                (incident_id, now_iso, summary, json_dumps({})),
            )
            if notify_recovery:
                dedup_key = f"inc:{incident_id}:recovered:{now_iso[:16]}"
                connection.execute(
                    """
                    INSERT OR IGNORE INTO outbox_notifications(
                        dedup_key, incident_id, environment, category, severity,
                        title, body, link_path, status, attempts, max_attempts,
                        next_attempt_at, created_at, is_demo
                    ) VALUES (?, ?, ?, 'recovery', 'informational', ?, ?, '/', 'pending', 0, 5, ?, ?, 0)
                    """,
                    (
                        dedup_key,
                        incident_id,
                        row["environment"],
                        format_notification_title(
                            row["environment"], f"{row['service']} recovered", service=row["service"]
                        ),
                        append_container_id(
                            clean_notification_text(format_service_text(summary, row["service"])),
                            container_id,
                        ),
                        now_iso,
                        now_iso,
                    ),
                )
        return self.db.fetch_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))

    def resolve_by_fingerprint(
        self,
        *,
        environment: str,
        service: str,
        category: str,
        fingerprint: str,
        summary: str,
        notify_recovery: bool = True,
        container_id: str = "",
    ) -> dict[str, Any] | None:
        row = self.db.fetch_one(
            """
            SELECT id FROM incidents
            WHERE environment = ? AND service = ? AND category = ?
              AND fingerprint = ? AND status IN ('open', 'acknowledged')
            ORDER BY id DESC LIMIT 1
            """,
            (environment, service, category, fingerprint),
        )
        if not row:
            return None
        return self.resolve_incident(
            int(row["id"]), summary=summary, notify_recovery=notify_recovery, container_id=container_id
        )
