from __future__ import annotations

import json
import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from config.settings import load_settings
from src.collectors.availability import AvailabilityCollector
from src.collectors.docker_logs import MAX_LOG_REQUESTS_PER_CYCLE, DockerAndLogCollector
from src.collectors.ssh import SSHCollector, build_local_commands, build_remote_command
from src.core.redactor import parse_utc_iso
from src.monitoring.rules import RuleEngine
from src.monitoring.supervisor import MonitoringSupervisor
from src.notifications.services.fcm_token import DeviceManager
from src.notifications.services.message import append_container_id
from src.notifications.services.notification import PushDeliveryService
from src.storage.db import Database


class RecoveryHarness:
    def __init__(self, tmp_path: Path, *, max_bytes: int = 262144) -> None:
        self.now = datetime(2026, 12, 25, 10, tzinfo=UTC)
        self.settings = load_settings(
            {
                "STATE_DIRECTORY": str(tmp_path),
                "LOCAL_ENABLED": "true",
                "LOCAL_TRANSPORT": "local",
                "LOCAL_COMPOSE_DIRECTORY": "/srv/example",
                "LOCAL_COMPOSE_PROJECT": "example",
                "LOCAL_SERVICES": "django",
                "LOCAL_HEALTH_URL": "http://localhost.invalid/health",
                "PRODUCTION_ENABLED": "false",
                "STAGING_ENABLED": "false",
                "FCM_ENABLED": "false",
                "EMAIL_ENABLED": "false",
                "LLM_ENABLED": "false",
            }
        )
        self.environment = self.settings.environments["local"]
        self.db = Database(self.settings.sqlite_path)
        self.container_id = "a" * 64
        self.logs: list[tuple[datetime, str]] = []
        self.requests: list[list[str]] = []
        self.offline = False
        self.fail_log_request: int | None = None
        self.log_requests = 0
        self.max_bytes = max_bytes
        self.collector = self.new_collector()

    def new_collector(self) -> DockerAndLogCollector:
        return DockerAndLogCollector(
            self.db, SSHCollector(runner=self.run, clock=lambda: self.now), clock=lambda: self.now
        )

    def run(self, argv: list[str], timeout: int, max_bytes: int) -> dict[str, object]:
        self.requests.append(argv)
        if self.offline:
            return {"exit_code": 1, "stdout": "partial response", "stderr": "connection unavailable"}
        if "ps" in argv:
            return {
                "exit_code": 0,
                "stdout": json.dumps(
                    {
                        "Service": "django",
                        "ID": self.container_id,
                        "Image": "example:v2",
                        "State": "running",
                    }
                ),
            }
        if "logs" in argv:
            self.log_requests += 1
            if self.log_requests == self.fail_log_request:
                return {"exit_code": 1, "stdout": "partial response", "stderr": "connection interrupted"}
            start = parse_utc_iso(argv[argv.index("--since") + 1])
            end = parse_utc_iso(argv[argv.index("--until") + 1])
            text = "".join(
                f"{ts.isoformat().replace('+00:00', 'Z')} {message}\n"
                for ts, message in self.logs
                if start <= ts <= end
            )
            encoded = text.encode()
            return {
                "exit_code": 0,
                "stdout": encoded[: self.max_bytes].decode(errors="replace"),
                "truncated": len(encoded) > self.max_bytes,
            }
        if "events" in argv:
            return {"exit_code": 0, "stdout": ""}
        return {"exit_code": 0, "stdout": "/dev/example 100 10 90 10% /\nMem: 1000 100 0 0 0 900\n"}

    def collect(self) -> dict:
        return self.collector.collect_service_logs(self.environment, "django", container_id=self.container_id)

    def checkpoint(self) -> dict:
        row = self.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key = 'logs:local:django'")
        assert row is not None
        return row

    def supervisor(self) -> MonitoringSupervisor:
        reports = Mock()
        reports.generate_daily_report.return_value = None
        return MonitoringSupervisor(
            db=self.db,
            settings=self.settings,
            availability=AvailabilityCollector(
                self.db,
                http_probe=lambda url, timeout: (200, None, 1),
                clock=lambda: self.now,
            ),
            docker_logs=self.collector,
            rules=RuleEngine(self.db, self.settings, clock=lambda: self.now),
            push=PushDeliveryService(
                self.db,
                self.settings,
                DeviceManager(self.db, self.settings),
                clock=lambda: self.now,
            ),
            reports=reports,
            agent=Mock(),
            clock=lambda: self.now,
        )


def test_log_templates_bound_the_time_window_without_losing_the_backlog(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    command = build_remote_command(
        # Command construction only; this test never executes SSH.
        h.environment.__class__(
            name="example", enabled=True, ssh_host_alias="example-host", services=("django",)
        ),
        "compose_logs",
        service="django",
        since_iso="2026-12-25T10:00:00Z",
        until_iso="2026-12-25T10:05:00Z",
    )
    args = shlex.split(command)
    assert args[args.index("--tail") + 1] == "all"
    assert "--since" in args and "--until" in args
    (local,) = build_local_commands(
        h.environment,
        "compose_logs",
        service="django",
        since_iso="2026-12-25T10:00:00Z",
        until_iso="2026-12-25T10:05:00Z",
    )
    assert local[:4] == ["docker", "--context", "default", "compose"]
    assert local[local.index("--tail") + 1] == "all"
    (snapshot,) = build_local_commands(h.environment, "compose_ps")
    assert "--all" in snapshot


def test_reconnect_recovers_more_than_200_lines_and_resumes_after_restart(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    original_checkpoint = h.checkpoint()["cursor_value"]
    start = h.now
    h.logs = [(start + timedelta(milliseconds=i + 1), f"recovered line {i}") for i in range(350)]
    h.now += timedelta(minutes=10)
    h.offline = True
    assert h.collect()["ok"] is False
    assert h.checkpoint()["cursor_value"] == original_checkpoint
    h.offline = False
    h.collector = h.new_collector()
    result = h.collect()
    assert result["caught_up"] is True
    assert len(result["events"]) == 350
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 350
    assert h.collect()["events"] == []
    assert parse_utc_iso(h.checkpoint()["cursor_value"]) == h.now


def test_failed_first_collection_preserves_the_start_of_the_outage(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    start = h.now
    h.offline = True
    assert not h.collect()["ok"]
    checkpoint = h.checkpoint()["cursor_value"]
    h.logs = [(start + timedelta(minutes=1), "logged during first outage")]
    h.now += timedelta(hours=1)
    h.offline = False
    h.collector = h.new_collector()
    for _ in range(5):
        if h.collect()["caught_up"]:
            break
    assert h.db.fetch_one("SELECT message FROM normalized_events")["message"] == "logged during first outage"
    assert parse_utc_iso(checkpoint) < start
    assert parse_utc_iso(h.checkpoint()["cursor_value"]) == h.now


def test_truncated_backlog_is_split_and_pending_windows_survive_restart(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path, max_bytes=120)
    h.collect()
    start = h.now
    h.logs = [(start + timedelta(seconds=i * 2), f"message {i}") for i in range(1, 9)]
    h.now += timedelta(seconds=20)
    first = h.collect()
    assert first["caught_up"] is False
    assert h.checkpoint()["gap_detected"]
    assert h.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key = 'log_window:local:django'")
    h.collector = h.new_collector()
    for _ in range(20):
        before = h.log_requests
        result = h.collect()
        assert h.log_requests - before <= MAX_LOG_REQUESTS_PER_CYCLE
        if result["caught_up"]:
            break
    assert result["caught_up"] is True
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 8
    assert not h.checkpoint()["gap_detected"]
    assert (
        h.db.fetch_one("SELECT * FROM collection_cursors WHERE source_key = 'log_window:local:django'")
        is None
    )


def test_dense_identical_timestamps_never_advance_past_unread_logs(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path, max_bytes=90)
    h.collect()
    checkpoint = h.checkpoint()["cursor_value"]
    h.logs = [(h.now, f"dense message {i}") for i in range(10)]
    h.now += timedelta(seconds=1)
    for _ in range(8):
        result = h.collect()
    assert not result["caught_up"]
    assert result["gap_reason"] == "log_timestamp_density_exceeds_batch_limit"
    assert h.checkpoint()["cursor_value"] == checkpoint
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 0


def test_partial_progress_is_committed_before_a_later_connection_failure(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    start = h.now
    h.logs = [(start + timedelta(seconds=i * 60), f"message {i}") for i in range(1, 16)]
    h.now += timedelta(minutes=15)
    h.fail_log_request = h.log_requests + 2
    result = h.collect()
    assert not result["ok"]
    assert parse_utc_iso(h.checkpoint()["cursor_value"]) == start + timedelta(minutes=5)
    assert len(result["events"]) == 5
    h.collector = h.new_collector()
    result = h.collect()
    assert result["caught_up"]
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 15


def test_clock_regression_never_rewinds_the_checkpoint(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    checkpoint = h.checkpoint()["cursor_value"]
    h.now -= timedelta(minutes=2)
    requests = h.log_requests
    result = h.collect()
    assert result["gap_reason"] == "monitor_clock_behind_checkpoint"
    assert h.checkpoint()["cursor_value"] == checkpoint
    assert h.log_requests == requests


def test_timed_out_oversized_response_is_retried_in_a_smaller_window(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    h.now += timedelta(seconds=30)
    real_runner = h.collector.ssh._runner
    assert real_runner is not None
    attempts = []

    def runner(argv: list[str], timeout: int, max_bytes: int) -> dict[str, object]:
        attempts.append(argv)
        if len(attempts) == 1:
            return {"exit_code": -1, "stdout": "partial", "truncated": True, "timed_out": True}
        return real_runner(argv, timeout, max_bytes)

    h.collector.ssh._runner = runner
    assert h.collect()["caught_up"]
    assert parse_utc_iso(attempts[1][attempts[1].index("--until") + 1]) < h.now


def test_unordered_subsecond_logs_are_not_skipped_or_collapsed(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    h.logs = [(h.now + timedelta(microseconds=i), "same message") for i in (800000, 200000, 500000)]
    h.now += timedelta(seconds=1)
    assert len(h.collect()["events"]) == 3
    assert h.collect()["events"] == []
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 3


def test_log_inserts_and_checkpoint_rollback_together(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    h.collect()
    checkpoint = h.checkpoint()["cursor_value"]
    h.logs = [(h.now + timedelta(seconds=i), f"message {i}") for i in (1, 2)]
    h.now += timedelta(seconds=3)
    from src.collectors.docker_logs import normalize_event

    with (
        patch(
            "src.collectors.docker_logs.normalize_event",
            side_effect=[
                normalize_event(
                    environment="local",
                    service="django",
                    source="compose_logs",
                    event_type="log_line",
                    message="message 1",
                ),
                RuntimeError("interrupted batch"),
            ],
        ),
        pytest.raises(RuntimeError, match="interrupted batch"),
    ):
        h.collect()
    assert h.checkpoint()["cursor_value"] == checkpoint
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 0
    assert len(h.collect()["events"]) == 2


def test_snapshot_detects_replacement_after_missed_events_once(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    supervisor = h.supervisor()
    supervisor.run_once()
    assert h.checkpoint()["container_id"] == "a" * 64
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM deployments")["n"] == 0
    h.offline = True
    h.now += timedelta(minutes=1)
    supervisor.run_once()
    assert h.checkpoint()["container_id"] == "a" * 64
    h.offline = False
    h.container_id = "b" * 64
    h.now += timedelta(minutes=1)
    supervisor.run_once()
    supervisor.run_once()
    assert h.checkpoint()["container_id"] == "b" * 64
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM deployments")["n"] == 1
    alert = h.db.fetch_one("SELECT * FROM outbox_notifications WHERE category = 'deployments'")
    assert alert["title"] == "[local] Deployment / container change in backend"
    assert alert["body"] == "A different container was detected for this service. Container: bbbbbbbbbbbb"
    assert len(alert["body"]) <= 240


def test_log_health_recovers_only_after_all_pending_windows_are_processed(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    supervisor = h.supervisor()
    supervisor.run_once()
    start = h.now
    h.logs = [(start + timedelta(minutes=1), "Traceback (most recent call last): recovered error")]
    h.now += timedelta(minutes=30)
    supervisor.run_once()
    health = h.db.fetch_one(
        "SELECT status FROM incidents WHERE fingerprint = 'monitor_health:local:logs:django'"
    )
    assert health["status"] == "open"
    assert parse_utc_iso(h.checkpoint()["cursor_value"]) < h.now
    assert h.db.fetch_one("SELECT id FROM outbox_notifications WHERE category = 'application_errors'")
    supervisor.run_once()
    health = h.db.fetch_one(
        "SELECT status FROM incidents WHERE fingerprint = 'monitor_health:local:logs:django'"
    )
    assert health["status"] == "resolved"
    assert parse_utc_iso(h.checkpoint()["cursor_value"]) == h.now
    assert h.db.fetch_one("SELECT COUNT(*) AS n FROM normalized_events")["n"] == 1


@pytest.mark.parametrize("as_array", [True, False])
def test_snapshot_supports_compose_json_formats(tmp_path: Path, as_array: bool) -> None:
    h = RecoveryHarness(tmp_path)
    rows = [{"Service": "django", "ID": "a" * 64, "State": "running"}]
    runner = Mock(return_value={"exit_code": 0, "stdout": json.dumps(rows if as_array else rows[0])})
    collector = DockerAndLogCollector(h.db, SSHCollector(runner=runner))
    assert (
        collector.collect_container_state(h.environment)["containers"]["django"]["container_id"] == "a" * 64
    )


@pytest.mark.parametrize(
    "response",
    [
        {"exit_code": 1},
        {"exit_code": 0, "stdout": "{partial", "truncated": True},
        {"exit_code": 0, "stdout": '{"State":"running"}'},
    ],
)
def test_incomplete_snapshots_do_not_supply_container_ids(tmp_path: Path, response: dict) -> None:
    h = RecoveryHarness(tmp_path)
    collector = DockerAndLogCollector(h.db, SSHCollector(runner=Mock(return_value=response)))
    snapshot = collector.collect_container_state(h.environment)
    assert not snapshot["ok"]
    assert snapshot["containers"] == {}


def test_replicas_are_not_mistaken_for_container_replacements(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    rows = [{"Service": "django", "ID": char * 64, "State": "running"} for char in ("a", "b")]
    collector = DockerAndLogCollector(
        h.db, SSHCollector(runner=Mock(return_value={"exit_code": 0, "stdout": json.dumps(rows)}))
    )
    assert collector.collect_container_state(h.environment)["containers"] == {}


def test_container_alerts_and_recoveries_put_only_a_short_id_last(tmp_path: Path) -> None:
    h = RecoveryHarness(tmp_path)
    rules = RuleEngine(h.db, h.settings)
    rules.evaluate_docker_event(
        {"environment": "staging", "service": "django", "action": "stop", "container_id": "a" * 64}
    )
    alert = h.db.fetch_one("SELECT * FROM outbox_notifications ORDER BY id DESC LIMIT 1")
    assert alert["title"] == "[stage] Container backend stopped (stop)"
    assert alert["body"] == "Docker reported a stop event for this container. Container: aaaaaaaaaaaa"
    rules.evaluate_docker_event(
        {"environment": "staging", "service": "django", "action": "start", "container_id": "b" * 64}
    )
    recovery = h.db.fetch_one("SELECT * FROM outbox_notifications ORDER BY id DESC LIMIT 1")
    assert recovery["body"] == "Container backend started. Container: bbbbbbbbbbbb"
    assert append_container_id("x" * 300, "a" * 64).endswith(" Container: aaaaaaaaaaaa")
    assert len(append_container_id("x" * 300, "a" * 64)) == 240
