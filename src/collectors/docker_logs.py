from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from config.settings import EnvironmentTarget
from src.collectors.journal_replay import JournalReplay
from src.collectors.ssh import SSHCollector
from src.core.redactor import normalize_event, parse_utc_iso, redact_text, to_utc_iso, utc_now
from src.storage.db import Database, json_dumps

LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(.*)$")
DOCKER_EVENT_HISTORY_LIMIT = 256
LOG_WINDOW_SECONDS = 300
MAX_LOG_REQUESTS_PER_CYCLE = 4


class DockerAndLogCollector:
    def __init__(
        self,
        db: Database,
        ssh: SSHCollector,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.ssh = ssh
        self.clock = clock

    def collect_docker_events(
        self, environment: EnvironmentTarget, *, persist_events: bool = True
    ) -> dict[str, Any]:
        if environment.event_journal_path:
            if not persist_events:
                return {"ok": False, "events": [], "error": "journal_replay_paused_max_state_bytes"}
            return JournalReplay(self.db, self.ssh, self.clock).collect(environment, self.record_deployment)
        source_key = f"docker_events:{environment.name}"
        cursor = self.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key = ?", (source_key,))
        since_iso = cursor["cursor_value"] if cursor else "5m"

        result = self.ssh.run_template(environment, "docker_events_snapshot", since_iso=since_iso)
        now_iso = to_utc_iso(self.clock())
        if result.exit_code != 0:
            self._upsert_cursor(
                source_key=source_key,
                environment=environment.name,
                service="docker",
                cursor_value=since_iso,
                container_id=None,
                updated_at=now_iso,
                gap_detected=True,
                gap_reason=f"ssh_exit_{result.exit_code}" + ("_timeout" if result.timed_out else ""),
            )
            return {
                "ok": False,
                "events": [],
                "gap_detected": True,
                "error": result.stderr.strip() or "ssh_failed",
            }

        parsed_events: list[dict[str, Any]] = []
        malformed_lines = 0
        latest_timestamp = since_iso
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue
            actor = payload.get("Actor", {}) if isinstance(payload.get("Actor"), dict) else {}
            attributes = actor.get("Attributes", {}) if isinstance(actor.get("Attributes"), dict) else {}
            action = str(payload.get("Action") or payload.get("status") or "unknown")
            service = str(
                attributes.get("com.docker.compose.service")
                or attributes.get("name")
                or payload.get("from")
                or "unknown"
            )
            container_id = str(payload.get("id") or actor.get("ID") or "")[:64]
            exit_code_raw = attributes.get("exitCode")
            exit_code = (
                int(exit_code_raw)
                if exit_code_raw is not None and str(exit_code_raw).lstrip("-").isdigit()
                else None
            )
            oom_killed = action.lower() == "oom" or str(attributes.get("oomKilled", "")).lower() == "true"
            unix_timestamp = payload.get("time")
            observed_iso = (
                to_utc_iso(datetime.fromtimestamp(int(unix_timestamp), tz=self.clock().tzinfo))
                if isinstance(unix_timestamp, (int, float))
                else now_iso
            )
            latest_timestamp = observed_iso
            excerpt, _ = redact_text(line, max_chars=512)
            image_ref = str(attributes.get("image") or payload.get("from") or "")
            self.db.execute(
                """
                INSERT INTO docker_events(
                    environment, service, container_id, action, image_ref,
                    exit_code, oom_killed, observed_at, raw_excerpt, is_demo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    environment.name,
                    service,
                    container_id,
                    action,
                    image_ref,
                    exit_code,
                    1 if oom_killed else 0,
                    observed_iso,
                    excerpt,
                ),
            )
            parsed_events.append(
                {
                    "environment": environment.name,
                    "service": service,
                    "container_id": container_id,
                    "action": action,
                    "image_ref": image_ref,
                    "exit_code": exit_code,
                    "oom_killed": oom_killed,
                    "observed_at": observed_iso,
                }
            )

        gap_detected = (
            result.truncated or len(parsed_events) >= DOCKER_EVENT_HISTORY_LIMIT or malformed_lines > 0
        )
        gap_reason = None
        if len(parsed_events) >= DOCKER_EVENT_HISTORY_LIMIT:
            gap_reason = "docker_256_event_buffer_limit_reached"
        elif result.truncated:
            gap_reason = "output_truncated"
        elif malformed_lines > 0:
            gap_reason = f"malformed_event_lines:{malformed_lines}"

        self._upsert_cursor(
            source_key=source_key,
            environment=environment.name,
            service="docker",
            cursor_value=latest_timestamp if parsed_events else now_iso,
            container_id=None,
            updated_at=now_iso,
            gap_detected=gap_detected,
            gap_reason=gap_reason,
        )
        return {
            "ok": True,
            "events": parsed_events,
            "gap_detected": gap_detected,
            "gap_reason": gap_reason,
            "malformed_lines": malformed_lines,
        }

    def collect_container_state(self, environment: EnvironmentTarget) -> dict[str, Any]:
        result = self.ssh.run_template(environment, "compose_ps")
        if result.exit_code != 0 or result.truncated:
            return {
                "ok": False,
                "containers": {},
                "error": result.stderr.strip() or "container_snapshot_incomplete",
            }
        try:
            output = result.stdout.strip()
            payload = (
                json.loads(output)
                if output.startswith("[")
                else [json.loads(line) for line in output.splitlines() if line.strip()]
            )
            if not isinstance(payload, list) or any(not isinstance(row, dict) for row in payload):
                raise ValueError("Expected container objects")
            candidates: dict[str, list[dict[str, Any]]] = {}
            for row in payload:
                service = row.get("Service")
                container_id = row.get("ID")
                if (
                    not isinstance(service, str)
                    or not service
                    or not isinstance(container_id, str)
                    or not container_id
                ):
                    raise ValueError("Container snapshot missing service or ID")
                if environment.services and service not in environment.services:
                    continue
                candidates.setdefault(service, []).append(row)
        except (ValueError, TypeError):
            return {"ok": False, "containers": {}, "error": "invalid_container_snapshot"}

        containers = {}
        ambiguous_services = []
        for service, rows in candidates.items():
            running = [row for row in rows if row.get("State") == "running"]
            selected = running or rows
            # A single ID cannot describe a scaled service. Do not mistake replicas for deployments.
            if len(selected) != 1:
                ambiguous_services.append(service)
                continue
            containers[service] = {
                "container_id": str(selected[0]["ID"]),
                "image_ref": str(selected[0].get("Image", "")),
            }
        return {
            "ok": not ambiguous_services,
            "containers": containers,
            "error": "ambiguous_service_replicas" if ambiguous_services else "",
        }

    def collect_service_logs(
        self,
        environment: EnvironmentTarget,
        service: str,
        *,
        container_id: str | None = None,
        persist_events: bool = True,
    ) -> dict[str, Any]:
        source_key = f"logs:{environment.name}:{service}"
        cursor = self.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key = ?", (source_key,))
        now = parse_utc_iso(to_utc_iso(self.clock()))
        since_iso = (
            cursor["cursor_value"] if cursor else to_utc_iso(now - timedelta(seconds=LOG_WINDOW_SECONDS))
        )
        previous_container = cursor["container_id"] if cursor else None
        container_replaced = bool(container_id and previous_container and container_id != previous_container)
        if cursor is None:
            self._upsert_cursor(
                source_key=source_key,
                environment=environment.name,
                service=service,
                cursor_value=since_iso,
                container_id=container_id,
                updated_at=to_utc_iso(now),
                gap_detected=True,
                gap_reason="log_initial_collection_pending",
            )
        new_events: list[dict[str, Any]] = []
        window_key = f"log_window:{environment.name}:{service}"
        window = self.db.fetch_one(
            "SELECT cursor_value FROM collection_cursors WHERE source_key = ?", (window_key,)
        )
        start = parse_utc_iso(since_iso)
        if start > now:
            return {
                "ok": False,
                "events": [],
                "gap_detected": True,
                "gap_reason": "monitor_clock_behind_checkpoint",
                "caught_up": False,
            }
        end = (
            min(parse_utc_iso(window["cursor_value"]), now)
            if window
            else min(start + timedelta(seconds=LOG_WINDOW_SECONDS), now)
        )
        ok = True
        caught_up = False
        gap_reason = "log_backlog_pending"

        for _ in range(MAX_LOG_REQUESTS_PER_CYCLE):
            until_iso = end.isoformat().replace("+00:00", "Z")
            result = self.ssh.run_template(
                environment, "compose_logs", service=service, since_iso=since_iso, until_iso=until_iso
            )
            if result.truncated and (result.exit_code == 0 or result.timed_out):
                # Retry a smaller interval; a partial response never advances the checkpoint.
                midpoint = start + (end - start) / 2
                if midpoint <= start or midpoint >= end:
                    gap_reason = "log_timestamp_density_exceeds_batch_limit"
                    break
                end = midpoint
                self._upsert_cursor(
                    source_key=window_key,
                    environment=environment.name,
                    service=service,
                    cursor_value=end.isoformat().replace("+00:00", "Z"),
                    container_id=None,
                    updated_at=to_utc_iso(now),
                    gap_detected=True,
                    gap_reason="log_batch_truncated",
                )
                gap_reason = "log_batch_truncated"
                continue
            if result.exit_code != 0:
                ok = False
                gap_reason = f"log_fetch_failed_exit_{result.exit_code}"
                break

            # Log inserts and the checkpoint commit together. Interrupted windows are retried.
            with self.db.transaction() as connection:
                new_events.extend(
                    self._store_log_batch(
                        connection,
                        environment,
                        service,
                        result.stdout,
                        container_id=container_id or previous_container,
                        container_replaced=container_replaced,
                        persist_events=persist_events,
                    )
                )
                since_iso = until_iso
                caught_up = end >= now
                self._upsert_cursor(
                    source_key=source_key,
                    environment=environment.name,
                    service=service,
                    cursor_value=since_iso,
                    container_id=container_id or previous_container,
                    updated_at=to_utc_iso(now),
                    gap_detected=not caught_up or not persist_events,
                    gap_reason=None if caught_up and persist_events else "log_backlog_pending",
                    connection=connection,
                )
                connection.execute("DELETE FROM collection_cursors WHERE source_key = ?", (window_key,))
            if caught_up:
                gap_reason = ""
                break
            start = end
            end = min(start + timedelta(seconds=LOG_WINDOW_SECONDS), now)
            gap_reason = "log_backlog_pending"

        if not persist_events:
            gap_reason = "raw_log_storage_paused_max_state_bytes"
        self._upsert_cursor(
            source_key=source_key,
            environment=environment.name,
            service=service,
            cursor_value=since_iso,
            container_id=container_id or previous_container,
            updated_at=to_utc_iso(now),
            gap_detected=bool(gap_reason),
            gap_reason=gap_reason or None,
        )
        return {
            "ok": ok,
            "events": new_events,
            "persisted": persist_events,
            "gap_detected": bool(gap_reason),
            "gap_reason": gap_reason or None,
            "container_replaced": container_replaced,
            "caught_up": caught_up,
        }

    def _store_log_batch(
        self,
        connection: sqlite3.Connection,
        environment: EnvironmentTarget,
        service: str,
        output: str,
        *,
        container_id: str | None,
        container_replaced: bool,
        persist_events: bool,
    ) -> list[dict[str, Any]]:
        new_events: list[dict[str, Any]] = []
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            match = LOG_TS_RE.match(line)
            if match:
                observed_timestamp = parse_utc_iso(match.group(1))
                message = match.group(2)
            else:
                observed_timestamp = self.clock()
                message = line
            observed_iso = to_utc_iso(observed_timestamp)
            # Keep Docker's subsecond precision for overlap deduplication.
            source_timestamp = match.group(1) if match else observed_iso
            dedup_key = hashlib.sha256(
                f"{environment.name}|{service}|{source_timestamp}|{message}".encode()
            ).hexdigest()
            if (
                persist_events
                and connection.execute(
                    "SELECT id FROM normalized_events WHERE dedup_key = ?", (dedup_key,)
                ).fetchone()
            ):
                continue

            event = normalize_event(
                environment=environment.name,
                service=service,
                source="compose_logs",
                event_type="log_line",
                message=message,
                observed_at=observed_timestamp,
                metadata={"container_id": container_id or "", "container_replaced": container_replaced},
            )
            if persist_events:
                connection.execute(
                    """
                    INSERT INTO normalized_events(
                        environment, service, source, event_type, severity,
                        observed_at, message, metadata_json, dedup_key, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        event["environment"],
                        event["service"],
                        event["source"],
                        event["event_type"],
                        event["severity"],
                        event["observed_at"],
                        event["message"],
                        json_dumps(event["metadata"]),
                        dedup_key,
                    ),
                )
            new_events.append(event)

        return new_events

    def collect_resources(self, environment: EnvironmentTarget) -> dict[str, Any]:
        result = self.ssh.run_template(environment, "host_resources")
        if result.exit_code != 0:
            return {"ok": False, "error": result.stderr.strip() or "ssh_failed"}

        disk_percent: int | None = None
        mem_percent: int | None = None
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 6 and parts[5] == "/" and parts[4].endswith("%"):
                with contextlib.suppress(ValueError):
                    disk_percent = int(parts[4].rstrip("%"))
            elif parts and parts[0] == "Mem:":
                with contextlib.suppress(ValueError):
                    total = int(parts[1])
                    if total > 0:
                        if len(parts) >= 7:
                            available = int(parts[6])
                            mem_percent = max(0, min(100, round(((total - available) / total) * 100)))
                        elif len(parts) >= 3:
                            used = int(parts[2])
                            mem_percent = max(0, min(100, round((used / total) * 100)))
        return {
            "ok": True,
            "environment": environment.name,
            "disk_percent": disk_percent,
            "mem_percent": mem_percent,
            "observed_at": to_utc_iso(self.clock()),
            "truncated": result.truncated,
        }

    def record_deployment(
        self,
        *,
        environment: str,
        service: str,
        image_digest: str | None = None,
        image_tag: str | None = None,
        commit_sha: str | None = None,
        ci_run_id: str | None = None,
        operator_identity: str | None = None,
        operator_source: str | None = None,
        outcome: str = "observed_lifecycle_change",
        availability_impact: str | None = None,
        evidence: dict[str, Any] | None = None,
        observed_at: datetime | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> int:
        cleaned_operator = (operator_identity or "").strip() or None
        if cleaned_operator and operator_source in {
            "ci_record",
            "linux_audit_auid",
            "individual_ssh_principal",
        }:
            confidence = f"verified_account:{operator_source}"
        elif cleaned_operator:
            confidence = "unverified_hint"
        else:
            confidence = "unknown"

        execute = connection.execute if connection is not None else self.db.execute
        result = execute(
            """
            INSERT INTO deployments(
                environment, service, observed_at, image_digest, image_tag,
                commit_sha, ci_run_id, operator_identity, operator_confidence,
                outcome, availability_impact, evidence_json, is_demo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                environment,
                service,
                to_utc_iso(observed_at or self.clock()),
                image_digest,
                image_tag,
                commit_sha,
                ci_run_id,
                cleaned_operator,
                confidence,
                outcome,
                availability_impact,
                json_dumps(evidence or {}),
            ),
        )
        return int(result.lastrowid or 0) if isinstance(result, sqlite3.Cursor) else int(result)

    def _upsert_cursor(
        self,
        *,
        source_key: str,
        environment: str,
        service: str,
        cursor_value: str,
        container_id: str | None,
        updated_at: str,
        gap_detected: bool,
        gap_reason: str | None,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        execute = connection.execute if connection is not None else self.db.execute
        execute(
            """
            INSERT INTO collection_cursors(
                source_key, environment, service, cursor_value, container_id,
                updated_at, gap_detected, gap_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_key) DO UPDATE SET
                cursor_value = excluded.cursor_value,
                container_id = excluded.container_id,
                updated_at = excluded.updated_at,
                gap_detected = excluded.gap_detected,
                gap_reason = excluded.gap_reason
            """,
            (
                source_key,
                environment,
                service,
                cursor_value,
                container_id,
                updated_at,
                1 if gap_detected else 0,
                gap_reason,
            ),
        )
