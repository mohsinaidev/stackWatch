from __future__ import annotations

import contextlib
import fcntl
import os
import threading
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from config.settings import Settings
from src.ai.investigator import AgenticInvestigator
from src.collectors.availability import AvailabilityCollector
from src.collectors.docker_logs import DockerAndLogCollector
from src.core.redactor import to_utc_iso, utc_now
from src.monitoring.rules import RuleEngine
from src.notifications.services.email_report import DailyReportService
from src.notifications.services.notification import PushDeliveryService
from src.storage.db import Database


class LockAcquisitionError(RuntimeError):
    pass


class ProcessLock:
    def __init__(self, lock_path: Path) -> None:
        self.lock_path = Path(lock_path)
        self._file_descriptor: int | None = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        file_descriptor = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(file_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            os.close(file_descriptor)
            raise LockAcquisitionError(
                f"Another stackWatch supervisor already holds lock {self.lock_path}."
            ) from error
        os.ftruncate(file_descriptor, 0)
        os.write(file_descriptor, f"{os.getpid()}\n".encode("ascii"))
        os.fsync(file_descriptor)
        self._file_descriptor = file_descriptor

    def release(self) -> None:
        if self._file_descriptor is not None:
            try:
                fcntl.flock(self._file_descriptor, fcntl.LOCK_UN)
            finally:
                os.close(self._file_descriptor)
                self._file_descriptor = None

    @property
    def held(self) -> bool:
        return self._file_descriptor is not None


class MonitoringSupervisor:
    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        availability: AvailabilityCollector,
        docker_logs: DockerAndLogCollector,
        rules: RuleEngine,
        push: PushDeliveryService,
        reports: DailyReportService,
        agent: AgenticInvestigator,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.db = db
        self.settings = settings
        self.availability = availability
        self.docker_logs = docker_logs
        self.rules = rules
        self.push = push
        self.reports = reports
        self.agent = agent
        self.clock = clock

        self.lock = ProcessLock(settings.state_directory / "supervisor.lock")
        self._stop_event = threading.Event()
        self._cycle_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self.lock.acquire()
        self._stop_event.clear()
        self._record_heartbeat("starting", "Supervisor lock acquired.")
        self._thread = threading.Thread(target=self._loop, name="stackwatch-supervisor", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
        self._record_heartbeat("stopped", "Graceful shutdown completed.")
        self.lock.release()

    def run_once(self) -> dict[str, Any]:
        if not self._cycle_lock.acquire(blocking=False):
            return {"status": "already_running", "environments": {}}
        try:
            return self._run_cycle()
        finally:
            self._cycle_lock.release()

    def _run_cycle(self) -> dict[str, Any]:
        now = self.clock()
        summary: dict[str, Any] = {
            "observed_at": to_utc_iso(now),
            "environments": {},
            "outbox": {},
        }
        self._record_heartbeat("running", "Cycle started.")

        touched_incident_ids: list[int] = []

        for environment_name, environment in self.settings.environments.items():
            if not environment.enabled:
                summary["environments"][environment_name] = {"status": "disabled"}
                continue
            environment_output: dict[str, Any] = {}

            if environment.health_url:
                probe = self.availability.probe_environment(environment)
                if probe is not None:
                    consecutive_failures = self.availability.consecutive_failures(environment.name)
                    incident = self.rules.evaluate_availability(
                        environment=environment.name,
                        status=probe.status,
                        consecutive_failures=consecutive_failures,
                        error_class=probe.error_class,
                        local_network_ok=probe.local_network_ok,
                    )
                    if incident and incident.get("status") == "open":
                        touched_incident_ids.append(int(incident["id"]))
                    environment_output["availability"] = probe.status

            if environment.ssh_host_alias or environment.transport == "local":
                try:
                    events_result = self.docker_logs.collect_docker_events(environment)
                    events_succeeded = bool(events_result.get("ok", False))
                    self.rules.evaluate_monitor_health(
                        environment=environment.name,
                        component="docker_events",
                        ok=events_succeeded,
                        error_detail=str(events_result.get("error", "")),
                    )
                    for event in events_result.get("events", []):
                        action = str(event.get("action", "")).lower()
                        service_name = str(event.get("service", ""))
                        new_container_id = str(event.get("container_id", ""))
                        if action == "start" and service_name and new_container_id:
                            cursor = self.db.fetch_one(
                                "SELECT container_id FROM collection_cursors WHERE source_key = ?",
                                (f"logs:{environment.name}:{service_name}",),
                            )
                            previous_container_id = str(cursor["container_id"] or "") if cursor else ""
                            if previous_container_id and previous_container_id != new_container_id:
                                image_ref = str(event.get("image_ref", ""))
                                self.docker_logs.record_deployment(
                                    environment=environment.name,
                                    service=service_name,
                                    image_tag=image_ref or None,
                                    outcome="container_replaced",
                                    evidence={
                                        "previous_container_id": previous_container_id,
                                        "container_id": new_container_id,
                                    },
                                )
                                self.rules.evaluate_deployment_change(
                                    environment=environment.name,
                                    service=service_name,
                                    container_id=new_container_id,
                                    image_ref=image_ref,
                                    reason="container_replaced",
                                )
                        incident = self.rules.evaluate_docker_event(event)
                        if incident and incident.get("status") == "open":
                            touched_incident_ids.append(int(incident["id"]))
                    environment_output["docker_events_ok"] = events_succeeded

                    for service in environment.services:
                        logs_result = self.docker_logs.collect_service_logs(environment, service)
                        logs_succeeded = bool(logs_result.get("ok", False))
                        self.rules.evaluate_monitor_health(
                            environment=environment.name,
                            component=f"logs:{service}",
                            ok=logs_succeeded,
                            error_detail="" if logs_succeeded else "log_collection_failed",
                        )
                        if logs_result.get("container_replaced"):
                            self.docker_logs.record_deployment(
                                environment=environment.name,
                                service=service,
                                outcome="container_replaced",
                                evidence={"source": "compose_logs"},
                            )
                            self.rules.evaluate_deployment_change(
                                environment=environment.name,
                                service=service,
                                container_id="",
                                image_ref="",
                                reason="container_replaced_during_log_collection",
                            )
                        if logs_result.get("events"):
                            for incident in self.rules.evaluate_log_batch(
                                environment.name, service, logs_result["events"]
                            ):
                                if incident and incident.get("status") == "open":
                                    touched_incident_ids.append(int(incident["id"]))

                    resources_snapshot = self.docker_logs.collect_resources(environment)
                    resources_succeeded = bool(resources_snapshot.get("ok", False))
                    self.rules.evaluate_monitor_health(
                        environment=environment.name,
                        component="resources",
                        ok=resources_succeeded,
                        error_detail=str(resources_snapshot.get("error", "")),
                    )
                    if resources_succeeded:
                        incident = self.rules.evaluate_disk_usage(
                            environment.name, resources_snapshot.get("disk_percent")
                        )
                        if incident and incident.get("status") == "open":
                            touched_incident_ids.append(int(incident["id"]))
                        memory_incident = self.rules.evaluate_memory_usage(
                            environment.name, resources_snapshot.get("mem_percent")
                        )
                        if memory_incident and memory_incident.get("status") == "open":
                            touched_incident_ids.append(int(memory_incident["id"]))
                    environment_output["resources_ok"] = resources_succeeded
                    self.rules.evaluate_monitor_health(
                        environment=environment.name,
                        component="collector",
                        ok=True,
                    )
                except Exception as error:
                    environment_output["collection_error"] = str(error)[:200]
                    self.rules.evaluate_monitor_health(
                        environment=environment.name,
                        component="collector",
                        ok=False,
                        error_detail=str(error),
                    )

            summary["environments"][environment_name] = environment_output

        # Deliver mobile push alerts first so optional AI triage never delays urgent alerts
        try:
            summary["outbox"] = self.push.process_pending_outbox()
        except Exception as error:
            summary["outbox_error"] = str(error)[:200]

        # Optional bounded local CLI agent triage (Antigravity / Codex) on newly opened incidents
        if self.settings.llm_enabled and touched_incident_ids:
            for incident_id in dict.fromkeys(touched_incident_ids):
                with contextlib.suppress(Exception):
                    self.agent.investigate_incident(incident_id)

        self._maybe_run_daily_report(now)
        self.db.prune_retention(self.settings.retention_days, now=now)
        self._record_heartbeat("idle", "Collection cycle completed.", success=True)
        return summary

    def _maybe_run_daily_report(self, now: datetime) -> None:
        timezone = ZoneInfo(self.settings.report_timezone)
        local_now = now.astimezone(timezone)
        send_hour, send_minute = map(int, self.settings.report_send_time.split(":"))
        if (local_now.hour, local_now.minute) >= (send_hour, send_minute):
            report_run = self.reports.generate_daily_report()
            if report_run and report_run.get("status") == "generated" and self.settings.email_enabled:
                self.reports.deliver_report(int(report_run["id"]))

    def _loop(self) -> None:
        interval = min(
            self.settings.http_check_interval_seconds,
            self.settings.log_check_interval_seconds,
        )
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as error:
                self._record_heartbeat("error", f"Cycle error: {error}")
            self._stop_event.wait(timeout=max(5, interval))

    def _record_heartbeat(self, status: str, detail: str, *, success: bool = False) -> None:
        now_iso = to_utc_iso(self.clock())
        existing = self.db.fetch_one(
            "SELECT last_success_at FROM worker_heartbeats WHERE worker_name = 'supervisor'"
        )
        last_success = now_iso if success else (existing["last_success_at"] if existing else None)
        self.db.execute(
            """
            INSERT INTO worker_heartbeats(worker_name, pid, last_heartbeat_at, last_success_at, status, detail)
            VALUES ('supervisor', ?, ?, ?, ?, ?)
            ON CONFLICT(worker_name) DO UPDATE SET
                pid = excluded.pid,
                last_heartbeat_at = excluded.last_heartbeat_at,
                last_success_at = excluded.last_success_at,
                status = excluded.status,
                detail = excluded.detail
            """,
            (os.getpid(), now_iso, last_success, status, detail[:300]),
        )
