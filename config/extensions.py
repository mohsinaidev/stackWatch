from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from flask import current_app

from config.settings import Settings, ValidationReport
from src.ai.investigator import AgenticInvestigator, ArchiveAISummarizer
from src.collectors.availability import AvailabilityCollector
from src.collectors.docker_logs import DockerAndLogCollector
from src.collectors.ssh import SSHCollector
from src.core.auth import AuthManager
from src.core.redactor import utc_now
from src.monitoring.rules import RuleEngine
from src.monitoring.supervisor import MonitoringSupervisor
from src.notifications.services import (
    DailyReportService,
    DeviceManager,
    FCMTokenService,
    FirebaseClientService,
    NotificationService,
    PushDeliveryService,
)
from src.notifications.services.smtp_submission import SMTPSubmission
from src.storage.archive import RetentionArchiveService
from src.storage.db import Database

EXTENSION_KEY = "stackwatch"


class RateLimiter:
    def __init__(self, monotonic_clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = monotonic_clock
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def is_limited(self, bucket: str, max_calls: int, window_seconds: int) -> bool:
        now = self._clock()
        with self._lock:
            hits = [timestamp for timestamp in self._hits.get(bucket, []) if now - timestamp < window_seconds]
            if len(hits) >= max_calls:
                self._hits[bucket] = hits
                return True
            hits.append(now)
            self._hits[bucket] = hits
            return False


@dataclass
class ServiceContainer:
    settings: Settings
    validation: ValidationReport
    db: Database
    auth: AuthManager
    devices: DeviceManager
    ssh: SSHCollector
    availability: AvailabilityCollector
    docker_logs: DockerAndLogCollector
    rules: RuleEngine
    push: PushDeliveryService
    reports: DailyReportService
    agent: AgenticInvestigator
    archives: RetentionArchiveService
    supervisor: MonitoringSupervisor
    rate_limiter: RateLimiter
    fcm_tokens: FCMTokenService
    firebase_client: FirebaseClientService
    notifications: NotificationService

    def __getitem__(self, key: str) -> Any:
        try:
            return getattr(self, key)
        except AttributeError as error:
            raise KeyError(key) from error

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)


def build_services(
    settings: Settings,
    validation: ValidationReport,
    *,
    clock: Callable[[], datetime] = utc_now,
    ssh_runner: Callable[..., dict[str, object]] | None = None,
    http_probe: Callable[..., Any] | None = None,
    fcm_transport: Any | None = None,
    smtp_sender: Callable[..., SMTPSubmission | None] | None = None,
    llm_provider_call: Callable[..., Any] | None = None,
    llm_cli_runner: Callable[..., tuple[int, str, str]] | None = None,
    archive_ai_provider_call: Callable[..., Any] | None = None,
    archive_ai_cli_runner: Callable[..., tuple[int, str, str]] | None = None,
    archive_ai_cli_resolver: Callable[..., list[tuple[str, str]]] | None = None,
) -> ServiceContainer:
    database = Database(settings.sqlite_path)
    devices = DeviceManager(database, settings, clock=clock)
    auth = AuthManager(
        settings,
        clock=clock,
        version_provider=devices.enrollment.session_version if devices.enrollment is not None else None,
    )
    ssh = SSHCollector(
        timeout_seconds=settings.ssh_timeout_seconds,
        max_output_bytes=settings.max_log_bytes_per_batch,
        runner=ssh_runner,
        clock=clock,
    )
    availability_kwargs: dict[str, Any] = {"clock": clock}
    if http_probe is not None:
        availability_kwargs["http_probe"] = http_probe
    availability = AvailabilityCollector(database, **availability_kwargs)
    docker_logs = DockerAndLogCollector(database, ssh, clock=clock)
    rules = RuleEngine(database, settings, clock=clock)
    push = PushDeliveryService(database, settings, devices, transport=fcm_transport, clock=clock)
    reports = DailyReportService(database, settings, availability, smtp_sender=smtp_sender, clock=clock)
    agent = AgenticInvestigator(
        database,
        settings,
        ssh=ssh,
        provider_call=llm_provider_call,
        cli_runner=llm_cli_runner,
        clock=clock,
    )
    archive_summarizer = ArchiveAISummarizer(
        settings,
        provider_call=archive_ai_provider_call,
        cli_runner=archive_ai_cli_runner if archive_ai_cli_runner is not None else llm_cli_runner,
        cli_resolver=archive_ai_cli_resolver,
    )
    archives = RetentionArchiveService(
        database,
        settings,
        availability,
        summarizer=archive_summarizer,
        clock=clock,
    )
    supervisor = MonitoringSupervisor(
        db=database,
        settings=settings,
        availability=availability,
        docker_logs=docker_logs,
        rules=rules,
        push=push,
        reports=reports,
        agent=agent,
        archives=archives,
        clock=clock,
    )
    rate_limiter = RateLimiter()
    fcm_tokens = FCMTokenService(devices)
    firebase_client = FirebaseClientService(settings, transport=fcm_transport)
    notifications = NotificationService(push, rate_limiter)
    return ServiceContainer(
        settings=settings,
        validation=validation,
        db=database,
        auth=auth,
        devices=devices,
        ssh=ssh,
        availability=availability,
        docker_logs=docker_logs,
        rules=rules,
        push=push,
        reports=reports,
        agent=agent,
        archives=archives,
        supervisor=supervisor,
        rate_limiter=rate_limiter,
        fcm_tokens=fcm_tokens,
        firebase_client=firebase_client,
        notifications=notifications,
    )


def get_services() -> ServiceContainer:
    return cast(ServiceContainer, current_app.extensions[EXTENSION_KEY])
