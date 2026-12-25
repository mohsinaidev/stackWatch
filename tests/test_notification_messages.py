from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

import pytest

from config.settings import load_settings
from src.core.redactor import to_utc_iso
from src.monitoring.rules import RuleEngine
from src.notifications.services.fcm_token import DeviceManager
from src.notifications.services.firebase_client import PushSendResult
from src.notifications.services.notification import PushDeliveryService
from src.storage.db import Database


@pytest.fixture
def rules(tmp_path: Path) -> RuleEngine:
    settings = load_settings(
        environ={
            "STATE_DIRECTORY": str(tmp_path),
            "SQLITE_PATH": str(tmp_path / "messages.sqlite3"),
            "RULE_404_THRESHOLD": "1",
            "RULE_VALIDATION_THRESHOLD": "1",
        }
    )
    return RuleEngine(
        Database(settings.sqlite_path),
        settings,
        clock=lambda: datetime(2026, 12, 25, 15, 3, tzinfo=UTC),
    )


def latest_message(rules: RuleEngine) -> dict:
    row = rules.db.fetch_one("SELECT * FROM outbox_notifications ORDER BY id DESC LIMIT 1")
    assert row is not None
    return row


def test_stage_outage_and_recovery_keep_internal_environment_and_timestamps(rules: RuleEngine) -> None:
    rules.evaluate_availability(
        environment="staging",
        status="timeout",
        consecutive_failures=2,
        error_class="timeout",
        local_network_ok=True,
    )
    alert = latest_message(rules)
    assert alert["title"] == "[stage] Backend unreachable (timeout)"
    assert alert["body"] == "The health check failed 2 times in a row."
    assert alert["environment"] == "staging"
    assert alert["created_at"] == to_utc_iso(rules.clock())
    assert to_utc_iso(rules.clock())[:16] in alert["dedup_key"]

    devices = DeviceManager(rules.db, rules.settings, clock=rules.clock)
    push = PushDeliveryService(rules.db, rules.settings, devices, clock=rules.clock)
    assert push._build_fcm_payload(alert)["data"]["environment"] == "staging"

    rules.evaluate_availability(
        environment="staging",
        status="up",
        consecutive_failures=0,
        error_class=None,
        local_network_ok=True,
    )
    recovery = latest_message(rules)
    assert recovery["title"] == "[stage] backend recovered"
    assert recovery["body"] == "HTTP health check recovered."
    assert recovery["category"] == "recovery"
    assert recovery["environment"] == "staging"


@pytest.mark.parametrize(
    ("method", "kwargs", "expected_body"),
    [
        ("evaluate_disk_usage", {"disk_percent": 96}, "Disk usage has reached the 85% alert threshold."),
        ("evaluate_memory_usage", {"mem_percent": 92}, "Memory usage has reached the 90% alert threshold."),
        (
            "evaluate_monitor_health",
            {"component": "docker_events", "ok": False},
            "The latest check failed. Monitoring data may be incomplete.",
        ),
    ],
)
def test_resource_and_collector_messages(
    rules: RuleEngine, method: str, kwargs: dict, expected_body: str
) -> None:
    getattr(rules, method)(environment="staging", **kwargs)
    message = latest_message(rules)
    assert message["title"].startswith("[stage] ")
    assert "staging" not in message["title"]
    assert message["body"] == expected_body


@pytest.mark.parametrize(
    ("action", "extra", "expected_body"),
    [
        ("oom", {}, "Docker killed the container because it ran out of memory."),
        ("unhealthy", {}, "The container is running, but its health check is failing."),
        ("die", {"exit_code": 137}, "The container exited with an error (code 137)."),
        ("stop", {}, "Docker reported a stop event for this container."),
        ("kill", {}, "Docker reported a kill event for this container."),
        ("restart", {}, "Docker reported a container restart."),
    ],
)
def test_container_messages(rules: RuleEngine, action: str, extra: dict, expected_body: str) -> None:
    rules.evaluate_docker_event({"environment": "staging", "service": "django", "action": action, **extra})
    message = latest_message(rules)
    assert message["title"].startswith("[stage] ")
    assert message["body"] == expected_body


@pytest.mark.parametrize(
    ("service", "label"),
    [
        ("django", "backend"),
        ("celery", "worker"),
        ("celery_email", "email worker"),
        ("celery_devices", "device worker"),
        ("celery_beat", "scheduler"),
        ("redis", "redis"),
        ("custom-worker", "custom-worker"),
    ],
)
def test_friendly_alert_and_recovery_names_preserve_service_identity(
    rules: RuleEngine, service: str, label: str
) -> None:
    event = {"environment": "local", "service": service, "action": "stop"}
    incident = rules.evaluate_docker_event(event)
    assert incident is not None
    assert incident["service"] == service
    assert incident["fingerprint"] == f"docker_stop:{service}"
    assert latest_message(rules)["title"] == f"[local] Container {label} stopped (stop)"

    recovered = rules.evaluate_docker_event({**event, "action": "start"})
    assert recovered is not None and recovered["id"] == incident["id"]
    assert recovered["status"] == "resolved"
    assert latest_message(rules)["title"] == f"[local] {label} recovered"
    assert latest_message(rules)["body"] == f"Container {label} started."

    rules.evaluate_monitor_health(environment="local", component=f"logs:{service}", ok=False)
    assert latest_message(rules)["title"] == f"[local] Monitoring collection failed for {label} logs"


@pytest.mark.parametrize(
    ("prefix", "level"),
    [
        ("2026-12-25T15:03:00Z ", ""),
        ("[2026-12-25 15:03:00,123: ERROR/MainProcess] ", "[ERROR/MainProcess] "),
        ("[25/Dec/2026:15:03:00 +0000] ", ""),
        ("08:03 p.m. ", ""),
    ],
)
def test_log_previews_remove_timestamps_and_keep_redaction(
    rules: RuleEngine, prefix: str, level: str
) -> None:
    rules.evaluate_log_batch(
        "staging",
        "celery",
        [{"message": f"{prefix}Unhandled exception password=Secret99 exit=137"}],
    )
    message = latest_message(rules)
    assert message["title"] == "[stage] Application exception in worker"
    assert "2026" not in message["body"]
    assert "15:03" not in message["body"]
    assert "08:03" not in message["body"]
    assert "p.m." not in message["body"]
    assert "Secret99" not in message["body"]
    assert "[REDACTED]" in message["body"]
    assert "exit=137" in message["body"]
    assert message["body"] == f"[worker] {level}Unhandled exception password=[REDACTED] exit=137"
    incident = rules.db.fetch_one("SELECT evidence_json FROM incidents LIMIT 1")
    assert incident is not None and prefix in incident["evidence_json"]


@pytest.mark.parametrize(
    ("log", "expected_body"),
    [
        ("status=404 missing", "HTTP 404 responses in the latest collected logs: 1."),
        ("validation error 422 bad payload", "Validation errors in the latest collected logs: 1."),
    ],
)
def test_count_alerts_have_descriptions(rules: RuleEngine, log: str, expected_body: str) -> None:
    rules.evaluate_log_batch("staging", "django", [{"message": log}])
    assert latest_message(rules)["body"] == expected_body


def test_test_push_has_no_timestamp(rules: RuleEngine) -> None:
    devices = DeviceManager(rules.db, rules.settings, clock=rules.clock)
    device = devices.register_device(fcm_token="test-token-" + "x" * 24, label="Test", platform="web")
    transport = Mock()
    transport.send.return_value = PushSendResult(accepted=True)
    push = PushDeliveryService(rules.db, rules.settings, devices, transport=transport, clock=rules.clock)
    result = push.send_test_notification(device["id"])
    assert result["ok"]
    data = transport.send.call_args.args[1]["data"]
    assert data["body"] == "Notifications are working. You're ready to receive server alerts."
    assert to_utc_iso(rules.clock()) in data["tag"]
